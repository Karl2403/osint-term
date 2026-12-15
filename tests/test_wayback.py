from __future__ import annotations

import asyncio
import json
import time

import pytest

from osint.core.models import E, Entity
from osint.modules.web import wayback


class FakeHttp:
    def __init__(self, status=200, text="", delay=0.0):
        self.status, self.text, self.delay, self.calls = status, text, delay, []

    async def get(self, url, **kw):
        self.calls.append((url, kw))
        await asyncio.sleep(self.delay)
        return self.status, {}, self.text


CDX = json.dumps([["original", "timestamp", "statuscode"],
                  ["http://www.cliente.com/a.sql", "20200101000000", "200"],
                  ["http://dev.cliente.com/x?id=1", "20210101000000", "200"]])


def test_presupuesto_deriva_de_module_timeout():
    t150, b150 = wayback.presupuesto({"module_timeout": 150})
    t60, b60 = wayback.presupuesto({"module_timeout": 60})
    assert b150 == 90.0 and b60 == 36.0
    assert t150 <= wayback.TRY_CAP and t60 < t150
    assert t60 * 2 + 2.0 <= b60 + 1e-9


def test_consulta_sin_www_y_sin_collapse():
    http = FakeHttp(text=CDX)
    res = asyncio.run(wayback.run(Entity(E.DOMAIN, "www.cliente.com"), http, {}))
    url, kw = http.calls[0]
    assert "url=cliente.com&" in url and "collapse" not in url
    assert kw["timeout"] <= wayback.TRY_CAP
    assert any("dev.cliente.com" in r.title for r in res)
    assert any("ficheros interesantes" in r.title for r in res)


def test_respeta_el_presupuesto_y_no_cuelga():
    http = FakeHttp(delay=5)
    t0 = time.monotonic()
    res = asyncio.run(wayback.run(Entity(E.DOMAIN, "cliente.com"), http, {"module_timeout": 1}))
    assert time.monotonic() - t0 < 3 and res[0].kind == "error" and "no respondió" in res[0].title


def test_http_error_es_error_legible():
    res = asyncio.run(wayback.run(Entity(E.DOMAIN, "cliente.com"), FakeHttp(status=503), {}))
    assert res[0].kind == "error" and "503" in res[0].title


@pytest.mark.network
def test_wayback_latencia_collapse():
    """Mide el CDX con y sin collapse=urlkey. Tres ejecuciones; si todas < 15 s con collapse, ADR 0004."""
    import httpx
    base = "https://web.archive.org/cdx/search/cdx?url=example.com&matchType=domain&output=json&limit=1500"
    med: dict[str, list[float]] = {"sin": [], "con": []}
    for _ in range(3):
        for k, extra in (("sin", ""), ("con", "&collapse=urlkey")):
            t0 = time.monotonic()
            httpx.get(base + extra, timeout=60)
            med[k].append(time.monotonic() - t0)
    print(f"latencias CDX (s): {med}")
    assert all(t < 60 for v in med.values() for t in v)
    if all(t < 15 for t in med["con"]):
        pytest.fail("collapse=urlkey responde < 15 s tres veces seguidas: abre el ADR 0004 y cámbialo")
