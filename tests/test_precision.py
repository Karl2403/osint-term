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
    assert (default_source("media.exif", img) or "").startswith("file:///")
    assert default_source("web.headers", Entity(E.DOMAIN, "example.com")) == "https://example.com/"
    assert default_source("dns.records", Entity(E.DOMAIN, "example.com")) is None   # sin URL: no se inventa
    assert default_source("email.validate", Entity(E.EMAIL, "a@example.com")) is None
    assert default_source("media.exif", Entity(E.IMAGE, "/no/existe.jpg")) is None


def test_source_file_valida_y_javascript_no(tmp_path: Path) -> None:
    data = _build(tmp_path, [_row("f", "media.exif", source="file:///tmp/x.jpg"),
                             _row("j", "web.headers", source="javascript:alert(1)")])
    assert [f["id"] for f in data["findings"]] == ["f"]


def test_media_faces_va_a_rostro() -> None:
    assert informe.section_of("media.faces") == "rostro"
    assert informe.section_of("face.search") == "rostro"
    assert informe.section_of("media.exif") == "imagen"
