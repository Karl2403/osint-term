"""Bloque 3: fuente obligatoria, cobertura con motivo, identidad con 2+ proveedores, umbrales en config."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from osint import face, face_pivot
from osint.core import config
from osint.report import informe

SEED = {"type": "email", "value": "a@example.com", "depth": 0, "parent": None, "source": "seed", "meta": {}}


def _row(i: str, module: str, title: str = "t", source: Any = "https://example.com/x", ts: float = 1796900000.0,
         kind: str = "data", note: str = "") -> dict[str, Any]:
    return {"module": module, "category": module.split(".")[0], "entity": SEED, "title": title, "kind": kind,
            "data": {}, "severity": "info", "confidence": 60, "source": source, "note": note, "id": i, "ts": ts}


def _build(tmp_path: Path, rows: list[dict[str, Any]], meta: dict[str, Any] | None = None) -> dict[str, Any]:
    d = tmp_path / "J"
    d.mkdir()
    (d / "report.json").write_text(json.dumps({"target": "a@example.com", "generated": "2026-12-10 18:30:00",
                                               "meta": {"type": "email", **(meta or {})}, "results": rows}))
    return informe.build_data(d, informe.load_job(d))


# ── fuente obligatoria ──────────────────────────────────────────────────
def test_sin_source_url_no_entra(tmp_path: Path) -> None:
    data = _build(tmp_path, [_row("ok", "email.validate"), _row("sf", "dns.records", source=None),
                             _row("js", "web.headers", source="javascript:alert(1)"),
                             _row("nots", "ip.geo", ts=0)])
    assert [f["id"] for f in data["findings"]] == ["ok"]
    f = data["findings"][0]
    assert f["source_url"] == "https://example.com/x" and f["retrieved_at"] == "2026-12-10T" + f["retrieved_at"][11:]
    assert data["job"]["sin_fuente"] == 3


def test_descartados_aparecen_en_cobertura(tmp_path: Path) -> None:
    data = _build(tmp_path, [_row("sf", "dns.records", source=None)])
    c = next(c for c in data["coverage"] if c["module"] == "dns.records")
    assert c["sin_fuente"] == 1 and c["results"] == 0 and "source_url" in c["motivo"]


# ── cobertura ───────────────────────────────────────────────────────────
def test_cobertura_ejecutado_omitido_fallido(tmp_path: Path) -> None:
    rows = [_row("a", "email.validate"),
            _row("b", "ip.abuseipdb", title="Cuota agotada", kind="error", source=None, note="HTTP 429"),
            _row("c", "face.search", title="skipped bing: falta BING_API_KEY", source=None)]
    data = _build(tmp_path, rows, {"skipped": {"ip.shodan": "requiere clave: shodan", "dns.axfr": ""}})
    cov = {c["module"]: c for c in data["coverage"]}
    assert cov["email.validate"]["status"] == "ejecutado"
    assert cov["ip.abuseipdb"]["status"] == "fallido" and "Cuota agotada" in cov["ip.abuseipdb"]["motivo"]
    assert "HTTP 429" in cov["ip.abuseipdb"]["motivo"]
    assert cov["face.search:bing"]["status"] == "omitido" and cov["face.search:bing"]["motivo"] == "falta BING_API_KEY"
    assert cov["ip.shodan"]["status"] == "omitido" and cov["ip.shodan"]["motivo"] == "requiere clave: shodan"
    assert cov["dns.axfr"]["motivo"] == "motivo no registrado por el módulo"   # nunca se inventa
    assert not any(f["kind"] == "error" or f["title"].startswith("skipped") for f in data["findings"])


def test_cobertura_lista_de_omitidos_antigua(tmp_path: Path) -> None:
    data = _build(tmp_path, [_row("a", "email.validate")], {"skipped": ["face.pimeyes"]})
    c = next(c for c in data["coverage"] if c["module"] == "face.pimeyes")
    assert c["status"] == "omitido" and c["motivo"]


def test_demo_cumple_la_regla() -> None:
    data = informe.build_data(informe.DEMO_DIR, informe.load_job(informe.DEMO_DIR))
    assert data["findings"] and all(f["source_url"] and f["retrieved_at"] for f in data["findings"])
    assert {c["status"] for c in data["coverage"]} >= {"ejecutado", "omitido", "fallido"}


# ── identidad ───────────────────────────────────────────────────────────
def test_nombre_un_proveedor_es_candidato() -> None:
    cands = [("Ana Ruiz", "yandex:title", "https://a.example/p")]
    ent = face_pivot._person_from(cands, "t")
    assert ent is not None
    assert ent.meta["proveedores"] == ["yandex"] and ent.meta["afirmada"] is False
    assert ent.meta["etiqueta"] == "candidato" and ent.meta["candidata"] is True


def test_nombre_dos_proveedores_es_identidad_probable() -> None:
    cands = [("Ana Ruiz", "yandex:title", "https://a.example/p"), ("Ana Ruiz", "tineye:title", "https://b.example/q")]
    ent = face_pivot._person_from(cands, "t")
    assert ent is not None
    assert ent.meta["proveedores"] == ["tineye", "yandex"] and ent.meta["afirmada"] is True
    assert ent.meta["etiqueta"] == "identidad probable"


def test_umbral_de_nombre_viene_de_config() -> None:
    cands = [("Ana Ruiz", "yandex:title", "https://a.example/p")]
    ent = face_pivot._person_from(cands, "t", {"face": {"nombre_min_proveedores": 1}})
    assert ent is not None and ent.meta["afirmada"] is True


# ── umbrales ────────────────────────────────────────────────────────────
def _matches(*provs: str) -> list[face.Match]:
    return [face.Match(provider=p, match_url="", source_page="https://a.example/p", thumbnail_url="",
                       score=None, title="") for p in provs]


def test_consenso_usa_umbral_de_config() -> None:
    assert config.DEFAULTS["face"]["consenso_min_proveedores"] == 2
    assert face.consensus(_matches("yandex", "tineye"))[0]["banda"] == "alta"
    assert face.consensus(_matches("yandex"))[0]["banda"] == "baja"
    assert face.consensus(_matches("yandex"), {"face": {"consenso_min_proveedores": 1}})[0]["banda"] == "alta"
    assert face.consensus(_matches("yandex", "tineye"), {"face": {"consenso_min_proveedores": 3}})[0]["banda"] == "baja"


def test_bandas_de_score_desde_config() -> None:
    assert face.band(80) == "alta" and face.band(79) == "media" and face.band(49) == "baja"
    assert face.band(60, {"face": {"banda_alta": 60}}) == "alta"


def test_config_yaml_sobrescribe_solo_las_claves_dadas(tmp_path: Path) -> None:
    f = tmp_path / "c.yaml"
    f.write_text("face:\n  banda_alta: 90\n")
    cfg = config.load(path=f)
    assert cfg["face"]["banda_alta"] == 90 and cfg["face"]["banda_media"] == 50
    assert config.DEFAULTS["face"]["banda_alta"] == 80   # los defaults no se mutan


# ── sin claves ──────────────────────────────────────────────────────────
def test_sin_clave_skipped_con_motivo_y_sin_datos(monkeypatch) -> None:
    for k in ("BING_API_KEY", "SERPAPI_KEY", "SERPAPI_API_KEY"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setattr(face, "env_key", lambda name, env_file=None: "")
    res = face.search(b"x", b"y", ["bing", "google_lens", "pimeyes"])
    assert res["clusters"] == []
    for name in ("bing", "google_lens", "pimeyes"):
        c = res["cobertura"][name]
        assert c["estado"] == "skipped" and c["motivo"]


# ── fuente por defecto: solo lo que el módulo leyó de verdad ────────────
def test_default_source() -> None:
    from osint.core.models import E, Entity
    from osint.core.runner import default_source
    img = Entity(E.IMAGE, str(Path(__file__).resolve().parent.parent / "fixtures" / "retrato_publico.jpg"))
    src, kind = default_source("media.exif", img) or ("", "")
    assert src.startswith("file:///") and kind == "local"
    assert default_source("web.headers", Entity(E.DOMAIN, "example.com")) == ("https://example.com/", "url")
    assert default_source("dns.records", Entity(E.DOMAIN, "example.com")) == ("local://dns.records", "local")
    assert default_source("email.validate", Entity(E.EMAIL, "a@example.com")) == ("local://email.validate", "local")
    assert default_source("ip.geo", Entity(E.IP, "8.8.8.8")) == ("local://ip.geo", "local")
    assert default_source("email.gravatar", Entity(E.EMAIL, "a@example.com"))[1] == "url"  # type: ignore[index]
    assert default_source("email.holehe", Entity(E.EMAIL, "a@example.com")) is None   # lo fija el propio módulo
    assert default_source("media.exif", Entity(E.IMAGE, "/no/existe.jpg")) is None


def test_dns_local_sale_en_el_informe_y_no_cuenta_como_descartado(tmp_path: Path) -> None:
    row = _row("d1", "dns.records", title="A: 93.184.216.34", source="local://dns.records")
    row["source_kind"] = "local"
    data = _build(tmp_path, [row, _row("x", "email.holehe", source=None)])
    f = next(f for f in data["findings"] if f["id"] == "d1")
    assert f["source_kind"] == "local" and f["source_url"] == "local://dns.records" and f["retrieved_at"]
    cov = {c["module"]: c for c in data["coverage"]}
    assert cov["dns.records"]["sin_fuente"] == 0 and cov["dns.records"]["results"] == 1
    assert data["job"]["sin_fuente"] == 1   # solo el que no tiene ni kind ni url


def test_local_sin_retrieved_at_se_descarta(tmp_path: Path) -> None:
    row = _row("d1", "dns.records", source="local://dns.records", ts=0)
    row["source_kind"] = "local"
    assert _build(tmp_path, [row])["findings"] == []


def test_kind_incoherente_con_la_fuente_se_descarta(tmp_path: Path) -> None:
    a = _row("a", "web.headers", source="https://example.com/")
    a["source_kind"] = "local"
    b = _row("b", "dns.records", source="local://dns.records")
    b["source_kind"] = "url"
    c = _row("c", "x.y", source="local://../../etc")
    assert _build(tmp_path, [a, b, c])["findings"] == []


def test_derived_apunta_a_hallazgo_existente(tmp_path: Path) -> None:
    base = _row("base", "email.validate", source="local://email.validate")
    ok = _row("d1", "email.score", source="finding:base")
    ok["source_kind"] = "derived"
    huerfano = _row("d2", "email.score", source="finding:nope")
    huerfano["source_kind"] = "derived"
    data = _build(tmp_path, [base, ok, huerfano])
    got = {f["id"]: f["source_kind"] for f in data["findings"]}
    assert got == {"base": "local", "d1": "derived"}
    assert data["job"]["sin_fuente"] == 1


def test_source_file_valida_y_javascript_no(tmp_path: Path) -> None:
    data = _build(tmp_path, [_row("f", "media.exif", source="file:///tmp/x.jpg"),
                             _row("j", "web.headers", source="javascript:alert(1)")])
    assert [f["id"] for f in data["findings"]] == ["f"]


# ── resumen ejecutivo: entidades clave y acciones pendientes ─────────────
def test_resumen_entidades_clave(tmp_path: Path) -> None:
    person = {"type": "person", "value": "Ana Ruiz", "depth": 1, "parent": "email:a@example.com",
              "source": "x", "meta": {}}
    rows = [_row("e1", "email.validate"),
            {"module": "person.search", "category": "person", "entity": person, "title": "Nombre Ana Ruiz",
             "kind": "entity", "data": {}, "severity": "medium", "confidence": 80,
             "source": "https://example.com/p", "note": "", "id": "p1", "ts": 1796900001.0}]
    data = _build(tmp_path, rows)
    hl = {h["tipo"]: h for h in data["entidades_resumen"]}
    assert hl["person"]["total"] == 1 and hl["person"]["valores"] == ["Ana Ruiz"]
    assert hl["email"]["total"] == 1 and hl["email"]["valores"] == ["a@example.com"]
    assert "rostro" not in hl and "dominios" not in hl   # solo tipos de _RESUMEN_TIPOS con entidades reales


def test_acciones_pendientes_derivan_de_cobertura(tmp_path: Path) -> None:
    data = _build(tmp_path, [_row("e1", "email.validate")],
                 {"skipped": {"ip.shodan": "requiere clave: shodan",
                              "intel.virustotal": "requiere clave: virustotal",
                              "dns.axfr": ""}})
    acc = {a["clave_env"]: a for a in data["job"]["acciones"]}
    assert acc["SHODAN_API_KEY"]["modulos"] == ["ip.shodan"]
    assert "servicios y vulnerabilidades" in acc["SHODAN_API_KEY"]["info"]
    assert "VT_API_KEY" in acc
    assert "dns.axfr" not in str(acc)   # motivo sin clave de API no genera una acción inventada


def test_media_faces_va_a_rostro() -> None:
    assert informe.section_of("media.faces") == "rostro"
    assert informe.section_of("face.search") == "rostro"
    assert informe.section_of("media.exif") == "imagen"
