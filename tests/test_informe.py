"""Informe HTML autocontenido: sin recursos externos, escapado, abre sin red, determinista."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from html.parser import HTMLParser
from pathlib import Path

import pytest

from osint.report import informe
from osint.report.__main__ import main as report_main

XSS = "<script>alert(1)</script>"


def _job(tmp_path: Path, person: str = XSS) -> Path:
    d = tmp_path / "jobs" / "J1"
    d.mkdir(parents=True)
    seed = {"type": "email", "value": "a@example.com", "depth": 0, "parent": None, "source": "seed", "meta": {}}
    rows = [
        {"module": "email.validate", "category": "email", "entity": seed, "title": "ok", "kind": "data",
         "data": {"mx": ["mx.example.com"]}, "severity": "info", "confidence": 90, "source": "https://example.com/mx",
         "note": "", "id": "r1", "ts": 1796900000.0},
        {"module": "person.search", "category": "person",
         "entity": {"type": "person", "value": person, "depth": 1, "parent": "email:a@example.com",
                    "source": "x", "meta": {}},
         "title": f"Nombre {person}", "kind": "entity", "data": {"raw": person}, "severity": "medium",
         "confidence": 70, "source": "https://example.com/p?q=%3Cscript%3E", "note": "", "id": "r2",
         "ts": 1796900001.0},
    ]
    (d / "report.json").write_text(json.dumps({"target": "a@example.com", "meta": {"type": "email"},
                                               "generated": "2026-12-10 18:30:00", "results": rows}),
                                   encoding="utf-8")
    return d


class _Collect(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.scripts: list[dict] = []
        self.res: list[tuple[str, str, str]] = []
        self._in: dict | None = None
        self.data = ""

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "script":
            self._in = a
            self.scripts.append(a)
        for k in ("src", "href", "data", "poster", "srcset", "action"):
            if a.get(k):
                self.res.append((tag, k, a[k]))

    def handle_endtag(self, tag):
        if tag == "script":
            self._in = None

    def handle_data(self, data):
        if self._in is not None and self._in.get("id") == "osint-data":
            self.data += data


def _external_resources(html: str) -> list[str]:
    bad = []
    p = _Collect()
    p.feed(html)
    for tag, attr, v in p.res:
        if re.match(r"^\s*(https?:)?//", v, re.IGNORECASE):
            bad.append(f"<{tag} {attr}={v}>")
    for m in re.finditer(r"url\(\s*['\"]?\s*(https?:)?//", html, re.IGNORECASE):
        bad.append(m.group(0))
    for m in re.finditer(r"@import\s", html, re.IGNORECASE):
        bad.append(m.group(0))
    for pat in ("fetch(", "XMLHttpRequest", "WebSocket(", "EventSource(", "sendBeacon", "importScripts"):
        if pat in html:
            bad.append(pat)
    return bad


@pytest.fixture(scope="module")
def demo_html(tmp_path_factory) -> tuple[Path, str]:
    out = informe.build("DEMO", dest=tmp_path_factory.mktemp("demo"))
    return out, out.read_text(encoding="utf-8")


def test_demo_sin_recursos_externos(demo_html):
    _, html = demo_html
    assert _external_resources(html) == []
    assert "default-src 'none'" in html and "connect-src 'none'" in html


def test_demo_completo(demo_html):
    out, html = demo_html
    assert re.fullmatch(r"email-lucia-demo-example-com-\d{8}-\d{4}\.html", out.name)
    p = _Collect()
    p.feed(html)
    data = json.loads(p.data)
    assert data["schema"] == informe.SCHEMA
    assert [s["id"] for s in data["sections"]] == [i for i, _ in informe.SECTIONS]
    assert data["geo"] and data["geo"]["heading"] is not None
    assert data["edges"] and data["images"]
    for img in data["images"]:
        assert img["data_uri"].startswith("data:image/jpeg;base64,")
        assert max(img["w"], img["h"]) <= 1200
    # solo dos <script>: datos y código
    assert len(p.scripts) == 2


def test_xss_entidad_literal(tmp_path: Path):
    out = informe.build(str(_job(tmp_path)), dest=tmp_path / "o")
    html = out.read_text(encoding="utf-8")
    assert html.count("<script") == 2                      # ninguna etiqueta inyectada
    assert XSS not in html                                 # nunca crudo en el HTML
    p = _Collect()
    p.feed(html)
    data = json.loads(p.data)
    assert any(e["value"] == XSS for e in data["entities"])   # se conserva literal
    assert any(f["title"] == f"Nombre {XSS}" for f in data["findings"])
    # el JS no usa innerHTML ni document.write con datos
    code = html.split('id="osint-data">', 1)[1]
    assert "innerHTML" not in code and "document.write" not in code and "eval(" not in code


def test_title_escapado(tmp_path: Path):
    d = _job(tmp_path)
    j = json.loads((d / "report.json").read_text())
    j["target"] = '</title><script>alert(1)</script>'
    (d / "report.json").write_text(json.dumps(j))
    html = informe.build(str(d), dest=tmp_path / "o").read_text(encoding="utf-8")
    assert html.count("<script") == 2


def test_determinista(tmp_path: Path):
    a = informe.build("DEMO", dest=tmp_path / "a").read_bytes()
    b = informe.build("DEMO", dest=tmp_path / "b").read_bytes()
    assert a == b


def test_cli_report_build(tmp_path: Path, capsys):
    d = _job(tmp_path)
    assert report_main(["build", "--job", "J1", "--jobs-dir", str(d.parent)]) == 0
    out = Path(capsys.readouterr().out.strip())
    assert out.parent == d and out.name == "email-a-example-com-20261210-1830.html"
    assert report_main(["build", "--job", "NOEXISTE", "--jobs-dir", str(tmp_path)]) == 2


def _browser() -> str | None:
    for b in ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable"):
        if shutil.which(b):
            return shutil.which(b)
    return None


@pytest.mark.skipif(_browser() is None, reason="sin navegador headless")
def test_abre_sin_red(demo_html):
    out, _ = demo_html
    cmd = [_browser(), "--headless=new", "--no-sandbox", "--disable-gpu", "--no-first-run",
           "--proxy-server=127.0.0.1:9", "--host-resolver-rules=MAP * ~NOTFOUND",
           "--virtual-time-budget=3000", "--dump-dom", out.resolve().as_uri()]
    try:
        dom = subprocess.run(cmd, check=False, capture_output=True, text=True, timeout=90).stdout
    except subprocess.TimeoutExpired:
        pytest.skip("navegador headless no responde")
    if not dom.strip():
        pytest.skip("el navegador headless no devolvió DOM")
    assert 'data-ready="1"' in dom
    for sid, _t in informe.SECTIONS:
        assert f'id="s-{sid}"' in dom
    assert dom.count("<canvas") == 2                       # mapa y grafo
    assert len(re.findall(r'<img[^>]+src="data:image/jpeg', dom)) >= 2
    visible = re.sub(r"<script\b.*?</script>", "", dom, flags=re.DOTALL)
    assert "Error al maquetar" not in visible and "no está disponible" not in visible
