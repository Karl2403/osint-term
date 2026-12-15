"""holehe y person.search propagan al hallazgo la URL que realmente consultaron."""
from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest

from osint.core.models import E, Entity
from osint.modules.email import holehe
from osint.modules.person import search
from osint.report import informe

EMAIL = Entity(E.EMAIL, "ana@example.com")
ENDPOINT = "https://api.fakesite.example/v2/account/check"


class _Resp:
    status_code = 200
    text = "{}"


class _Client:
    async def post(self, url: str, **kw: Any) -> _Resp:
        return _Resp()

    async def get(self, url: str, **kw: Any) -> _Resp:
        return _Resp()


async def fakesite(email: str, client: Any, out: list) -> None:
    await client.get("https://fakesite.example/")           # petición previa (cookie/CSRF)
    await client.post(ENDPOINT, json={"email": email})      # la que decide
    out.append({"name": "fakesite", "domain": "fakesite.example", "exists": True, "rateLimit": False,
                "emailrecovery": None, "phoneNumber": None, "others": None})


async def ausente(email: str, client: Any, out: list) -> None:
    await client.post("https://otro.example/check", json={})
    out.append({"name": "otro", "domain": "otro.example", "exists": False, "rateLimit": False})


class _Http:
    client = _Client()


def _to_report(tmp_path: Path, results: list) -> dict[str, Any]:
    rows = []
    for r in results:
        d = r.to_dict()
        d["ts"] = 1796900000.0
        rows.append(d)
    j = tmp_path / "J"
    j.mkdir()
    (j / "report.json").write_text(json.dumps({"target": EMAIL.value, "meta": {"type": "email"},
                                               "generated": "2026-12-10 18:30:00", "results": rows}))
    return informe.build_data(j, informe.load_job(j))


def test_holehe_positivo_lleva_su_endpoint(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(holehe, "holehe_checks", lambda: (fakesite, ausente))
    res = asyncio.run(holehe.run(EMAIL, _Http(), {"keys": {}}))
    pos = next(r for r in res if r.title.startswith("Registrado en fakesite"))
    assert pos.source == ENDPOINT and pos.data["endpoints"] == ["https://fakesite.example/", ENDPOINT]
    assert not any("otro" in r.title and r.kind == "finding" for r in res)
    data = _to_report(tmp_path, res)
    f = next(f for f in data["findings"] if f["title"].startswith("Registrado en fakesite"))
    assert f["source_kind"] == "url" and f["source_url"] == ENDPOINT
    assert next(c for c in data["coverage"] if c["module"] == "email.holehe")["results"] >= 1


def test_holehe_sin_peticion_registrada_no_inventa_fuente(monkeypatch: pytest.MonkeyPatch) -> None:
    async def sin_red(email: str, client: Any, out: list) -> None:
        out.append({"name": "x", "domain": "x.example", "exists": True, "rateLimit": False})
    monkeypatch.setattr(holehe, "holehe_checks", lambda: (sin_red,))
    res = asyncio.run(holehe.run(EMAIL, _Http(), {"keys": {}}))
    assert next(r for r in res if r.title.startswith("Registrado en x")).source is None


class _Search:
    def __init__(self, status: int, body: str) -> None:
        self.status, self.body, self.calls = status, body, []

    async def request(self, method: str, url: str, **kw: Any) -> tuple[int, dict, str]:
        self.calls.append((method, url, kw.get("body")))
        return self.status, {}, self.body


def test_person_search_consulta_limitada_lleva_la_url_de_busqueda(tmp_path: Path) -> None:
    http = _Search(429, "")
    res = asyncio.run(search.run(Entity(E.PERSON, "Ana Ruiz"), http, {}))
    lim = next(r for r in res if r.title.startswith("El buscador limitó"))
    assert lim.source == "https://html.duckduckgo.com/html/?q=%22Ana+Ruiz%22"   # última consulta lanzada
    assert lim.data["consulta"] == lim.source
    data = _to_report(tmp_path, res)
    f = next(f for f in data["findings"] if f["title"].startswith("El buscador limitó"))
    assert f["source_kind"] == "url" and f["source_url"] == lim.source


def test_person_search_resultado_conserva_pagina_y_consulta() -> None:
    body = ("<table><tr><td><a rel='nofollow' href='https://example.org/ana' class='result-link'>Ana Ruiz</a>"
            "</td></tr><tr><td class='result-snippet'>perfil</td></tr></table>")
    http = _Search(200, body)
    res = asyncio.run(search.run(Entity(E.PERSON, "Ana Ruiz"), http, {}))
    hit = next(r for r in res if r.title.startswith("Web:"))
    assert hit.source == "https://example.org/ana"
    assert hit.data["consulta"] == "https://lite.duckduckgo.com/lite/?q%3D".replace("%3D", "=") + "%22Ana%20Ruiz%22"
