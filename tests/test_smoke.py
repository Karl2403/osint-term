"""Pruebas sin red: detección, normalización, alcance, extracción, orquestador e informes."""
from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from osint.cli import build_parser, detect
from osint.core import config
from osint.core.extract import harvest
from osint.core.graph import Graph
from osint.core.models import E, Entity, Sev, result
from osint.core.registry import REGISTRY, load_modules, module, select
from osint.core.runner import Runner
from osint.core.util import base_domain, in_scope, is_public_ip
from osint.modules.dns._resolver import txt_value
from osint.report.writers import Reporter, safe_name

load_modules()


# ── modelos ────────────────────────────────────────────────────────────
def test_normalize():
    e = Entity(E.DOMAIN, "WWW.Example.COM.")      # cambio de contrato (fase 0): value conserva www.
    assert e.value == "www.example.com" and e.key == "domain:example.com"
    assert Entity(E.EMAIL, "Ana@Ejemplo.COM").value == "ana@ejemplo.com"
    assert Entity(E.ASN, "as15169").value == "AS15169"
    assert Entity(E.USERNAME, "@Ana_Lo").value == "ana_lo"


def test_invalid_entities():
    for t, v in ((E.DOMAIN, "not a domain"), (E.EMAIL, "sin-arroba"), (E.IP, "999.1.1.1"),
                 (E.HASH, "xyz")):
        with pytest.raises(ValueError):
            Entity(t, v)
        assert Entity.maybe(t, v) is None


def test_result_default_kind():
    # el fallo original: Result exigía 'kind' y todos los módulos reventaban
    r = result("x.y", "x", Entity(E.DOMAIN, "ejemplo.com"), "titulo")
    assert r.kind == "data" and r.severity is Sev.INFO


# ── detección ─────────────────────────────────────────────────────────
@pytest.mark.parametrize("value,etype", [
    ("ejemplo.com", E.DOMAIN), ("8.8.8.8", E.IP), ("2001:4860:4860::8888", E.IP),
    ("ana@ejemplo.com", E.EMAIL), ("@ana_lo", E.USERNAME), ("ana_lo", E.USERNAME),
    ("+34 600 123 456", E.PHONE), ("600123456", E.PHONE), ("Ana López", E.PERSON),
    ("https://bit.ly/x", E.URL), ("AS15169", E.ASN), ("10.0.0.0/8", E.CIDR),
    ("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", E.CRYPTO),
    ("0xde0b295669a9fd93d5f28d9ec85e40f4cb697bae", E.CRYPTO),
    ("d41d8cd98f00b204e9800998ecf8427e", E.HASH),
])
def test_detect(value, etype):
    assert detect(value).type is etype


def test_detect_files(tmp_path: Path):
    img = tmp_path / "foto con espacios.jpg"
    img.write_bytes(b"x")
    assert detect(f"'{img}'").type is E.IMAGE          # ruta arrastrada con comillas
    with pytest.raises(ValueError):
        detect(str(tmp_path / "no-existe.pdf"))
    assert detect("Acme SL", forced="company").type is E.COMPANY


# ── utilidades ─────────────────────────────────────────────────────────
def test_scope_helpers():
    assert base_domain("a.b.ejemplo.co.uk") == "ejemplo.co.uk"
    assert base_domain("www.ejemplo.es") == "ejemplo.es"
    assert in_scope("mail.ejemplo.com", {"ejemplo.com"})
    assert not in_scope("noejemplo.com", {"ejemplo.com"})
    assert is_public_ip("8.8.8.8") and not is_public_ip("192.168.1.1")


def test_txt_value():
    assert txt_value('"v=spf1 include:_spf.google.com " "-all"') == "v=spf1 include:_spf.google.com -all"
    assert txt_value('"v=DMARC1; p=reject"') == "v=DMARC1; p=reject"


def test_harvest_filters_noise():
    parent = Entity(E.DOMAIN, "ejemplo.com")
    text = "contacto: ana@ejemplo.com, logo@2x.png, 10.0.0.1, 8.8.8.8, script.js, api.ejemplo.com"
    keys = {e.key for e in harvest(text, "t", parent, 1)}
    assert "email:ana@ejemplo.com" in keys
    assert "ip:8.8.8.8" in keys and "ip:10.0.0.1" not in keys
    assert "domain:api.ejemplo.com" in keys
    assert not any("script.js" in k or "2x.png" in k for k in keys)


# ── configuración ─────────────────────────────────────────────────────
def test_profile_overrides_config_yaml():
    cfg = config.load("full")
    assert cfg["safe"] is False          # antes config.yaml (safe: true) lo anulaba
    assert config.load("passive")["safe"] is True


def test_parser_flags():
    a = build_parser().parse_args(["--no-cache", "--active", "-t", "company", "Acme"])
    assert a.no_cache and a.active and a.type == "company"


# ── registro y orquestador ────────────────────────────────────────────
def test_registry():
    assert len(REGISTRY) >= 35
    ids = {m.id for m in select(E.DOMAIN, safe=True, keys=set())}
    assert "dns.records" in ids and "web.exposed" not in ids      # activo excluido
    assert "dns.securitytrails" not in ids                        # requiere clave
    assert "dns.subdomains" not in {m.id for m in select(E.DOMAIN, depth=1)}


class _Sink:
    def __init__(self):
        self.rows = []

    def emit(self, res):
        self.rows.append(res)


def test_runner_scope_and_errors():
    calls: list[str] = []

    @module("fake_a", "zztest", (E.USERNAME,), "test")
    async def fake_a(ent, http, cfg):
        calls.append(ent.key)
        return [
            result("zztest.fake_a", "zztest", ent, "x", kind="entity",
                   entity=Entity(E.USERNAME, ent.value + "1")),
            result("zztest.fake_a", "zztest", ent, "bad", kind="entity",
                   entity=Entity(E.EMAIL, "ok@ejemplo.com")),
        ]

    @module("fake_b", "zztest", (E.USERNAME,), "test")
    async def fake_b(ent, http, cfg):
        raise RuntimeError("boom")

    sink = _Sink()
    cfg = {"concurrency": 4, "max_entities": 10, "harvest": True, "module_timeout": 5}
    runner = Runner(cfg, http=None, graph=Graph(), reporter=sink)
    asyncio.run(runner.run([Entity(E.USERNAME, "ana")], categories={"zztest"}, depth=1,
                           safe=True, keys=set()))
    assert calls == ["username:ana", "username:ana1"]         # profundidad respetada
    errors = [r for r in sink.rows if r.kind == "error"]
    assert errors and "boom" in errors[0].title                # una excepción no tumba el análisis
    assert runner.counts["errors"] == len(errors)
    for mid in ("zztest.fake_a", "zztest.fake_b"):
        REGISTRY.pop(mid)


# ── informes ──────────────────────────────────────────────────────────
def test_reports(tmp_path: Path):
    rep = Reporter(tmp_path, "/home/u/WhatsApp Image (1).jpeg", {"profile": "quick", "depth": 1})
    ent = Entity(E.DOMAIN, "ejemplo.com")
    rep.emit(result("dns.records", "dns", ent, "SPF ausente", kind="finding", severity=Sev.MED))
    rep.emit(result("web.headers", "web", ent, "<script>alert(1)</script>", kind="finding",
                    severity=Sev.LOW, source="javascript:alert(1)"))
    rep.emit(result("x.y", "x", ent, "fallo", kind="error"))
    rep.close()
    paths = rep.write_all()
    assert all(p.exists() for p in paths)
    assert "WhatsApp_Image_1_.jpeg" in rep.dir.name or "WhatsApp" in rep.dir.name
    html = (rep.dir / "report.html").read_text()
    assert "<script>alert(1)</script>" not in html            # escapado
    assert 'href="javascript:' not in html                     # enlaces peligrosos no clicables
    data = json.loads((rep.dir / "report.json").read_text())
    assert data["summary"]["errors"] == 1 and data["summary"]["severities"]["medium"] == 1
    assert "Cualquiera puede enviar" in (rep.dir / "report.md").read_text()


def test_safe_name():
    assert "/" not in safe_name("/a/b/c d.jpg") and safe_name("") == "objetivo"


def test_graph_exports(tmp_path: Path):
    g = Graph()
    a = Entity(E.DOMAIN, "ejemplo.com")
    b = Entity(E.IP, "8.8.8.8", parent=a.key)
    g.add_entity(a, "seed")
    g.add_entity(b, "dns.records")
    g.add_finding(result("m.x", "m", a, 'título "raro"', kind="finding"))
    for fmt in ("dot", "graphml", "json", "mermaid", "neo4j"):
        assert g.export(tmp_path / f"g.{fmt}", fmt).exists()


# ── metadatos de imagen ───────────────────────────────────────────────
def test_exif_ficha_e_identidades():
    from osint.modules.media.exif import build_ficha, identities
    tags = {"IFD0:Make": "Apple", "IFD0:Model": "iPhone 15 Pro",
            "IFD0:Artist": "Ana López García", "IFD0:Copyright": "© 2026 Ana López García",
            "XMP-iptcCore:CreatorWorkEmail": "Ana@Ejemplo.com",
            "ExifIFD:DateTimeOriginal": "2026:05:01 12:30:00"}
    f = build_ficha(tags)
    assert f["dispositivo"]["Marca"] == "Apple"
    assert f["fechas"]["Fecha de captura"].startswith("2026")
    ids = identities(tags)
    assert ids["nombres"] == ["Ana López García"]
    assert ids["correos"] == ["ana@ejemplo.com"]
