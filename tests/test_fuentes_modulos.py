"""holehe y person.search propagan al hallazgo la URL que realmente consultaron."""
from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import httpx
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

    async def request(self, method: str, url: str, **kw: Any) -> _Resp:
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


def test_holehe_request_con_url_en_kwarg(monkeypatch: pytest.MonkeyPatch) -> None:
    x = "https://kw.example/api/exists?probe=1#frag"

    async def por_request(email: str, client: Any, out: list) -> None:
        await client.request("POST", url=x)
        await client.get("data:text/plain,hola")                       # ignorada
        await client.get("https://duckduckgo.com/anomaly.js")          # ignorada
        out.append({"name": "kw", "domain": "kw.example", "exists": True, "rateLimit": False})

    monkeypatch.setattr(holehe, "holehe_checks", lambda: (por_request,))
    res = asyncio.run(holehe.run(EMAIL, _Http(), {"keys": {}}))
    pos = next(r for r in res if r.title.startswith("Registrado en kw"))
    assert pos.source == "https://kw.example/api/exists?probe=1"       # sin fragmento, con query
    assert pos.source_kind == "url" and pos.data["endpoints"] == [pos.source]


def test_holehe_sin_peticion_queda_sin_fuente_y_con_motivo(tmp_path: Path,
                                                           monkeypatch: pytest.MonkeyPatch) -> None:
    async def sin_red(email: str, client: Any, out: list) -> None:
        out.append({"name": "x", "domain": "x.example", "exists": True, "rateLimit": False})
    monkeypatch.setattr(holehe, "holehe_checks", lambda: (sin_red,))
    res = asyncio.run(holehe.run(EMAIL, _Http(), {"keys": {}}))
    pos = next(r for r in res if r.title.startswith("Registrado en x"))
    assert pos.source is None and pos.data["motivo_sin_fuente"] == "el check no registró petición"
    assert not any(r.source == "https://x.example/" for r in res)           # nunca la home
    data = _to_report(tmp_path, res)
    assert not any(f["title"].startswith("Registrado en x") for f in data["findings"])
    assert next(c for c in data["coverage"] if c["module"] == "email.holehe")["sin_fuente"] >= 1


def test_holehe_resumen_lleva_endpoint(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(holehe, "holehe_checks", lambda: (fakesite,))
    res = asyncio.run(holehe.run(EMAIL, _Http(), {"keys": {}}))
    for prefijo in ("Comprobados", "holehe:"):
        r = next(r for r in res if r.title.startswith(prefijo))
        assert r.source == ENDPOINT and r.source_kind == "url"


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
    assert hit.source_kind == "url"
    assert hit.data["consulta"] == "https://lite.duckduckgo.com/lite/?q=%22Ana%20Ruiz%22"


def test_person_search_enlaces_llevan_la_consulta() -> None:
    http = _Search(429, "")
    res = asyncio.run(search.run(Entity(E.PERSON, "Ana Ruiz"), http, {}))
    enlaces = [r for r in res if r.title.startswith("Buscar en")]
    assert len(enlaces) >= 5
    consulta = "https://html.duckduckgo.com/html/?q=%22Ana+Ruiz%22"
    assert all(r.source == consulta and r.source_kind == "url" for r in enlaces)
    assert all(r.data["enlace"].startswith("https://") for r in enlaces)
    assert [c[0] for c in http.calls] == ["GET", "POST"]          # dos intentos, vale la última


def test_holehe_check_con_cliente_propio(monkeypatch: pytest.MonkeyPatch) -> None:
    real = httpx.AsyncClient.send          # el send real, ANTES de sustituirlo

    async def fake_send(self: httpx.AsyncClient, request: httpx.Request, *a: Any, **kw: Any) -> httpx.Response:
        return httpx.Response(200, request=request, text="{}")
    monkeypatch.setattr(httpx.AsyncClient, "send", fake_send)       # sin red; el hook envuelve a este

    async def propio(email: str, client: Any, out: list) -> None:
        async with httpx.AsyncClient() as c:                          # no usa el cliente compartido
            await c.get(ENDPOINT)
        out.append({"name": "propio", "domain": "fakesite.example", "exists": True, "rateLimit": False})

    monkeypatch.setattr(holehe, "holehe_checks", lambda: (propio,))
    res = asyncio.run(holehe.run(EMAIL, _Http(), {"keys": {}}))
    assert next(r for r in res if r.title.startswith("Registrado en propio")).source == ENDPOINT
    assert httpx.AsyncClient.send is fake_send and httpx.AsyncClient.send is not real   # parche retirado
    assert holehe._DEPTH == 0 and holehe._ORIGINAL is None


def test_holehe_stream_registra_endpoint(monkeypatch: pytest.MonkeyPatch) -> None:
    class _Stream:
        async def __aenter__(self) -> _Resp:
            return _Resp()

        async def __aexit__(self, *a: object) -> None:
            return None

    class _C(_Client):
        def stream(self, method: str, url: str, **kw: Any) -> _Stream:
            return _Stream()

    class _H:
        client = _C()

    async def por_stream(email: str, client: Any, out: list) -> None:
        async with client.stream("GET", ENDPOINT + "#x") as r:
            assert r.status_code == 200
        out.append({"name": "st", "domain": "fakesite.example", "exists": True, "rateLimit": False})

    monkeypatch.setattr(holehe, "holehe_checks", lambda: (por_stream,))
    res = asyncio.run(holehe.run(EMAIL, _H(), {"keys": {}}))
    assert next(r for r in res if r.title.startswith("Registrado en st")).source == ENDPOINT


def test_holehe_resumen_es_determinista(monkeypatch: pytest.MonkeyPatch) -> None:
    async def a(email: str, client: Any, out: list) -> None:
        await asyncio.sleep(0.02)
        await client.post("https://a.example/check")
        out.append({"name": "alfa", "domain": "a.example", "exists": True, "rateLimit": False})

    async def z(email: str, client: Any, out: list) -> None:
        await client.post("https://z.example/check")
        out.append({"name": "zeta", "domain": "z.example", "exists": True, "rateLimit": False})

    monkeypatch.setattr(holehe, "holehe_checks", lambda: (a, z))
    fuentes = set()
    for _ in range(3):
        res = asyncio.run(holehe.run(EMAIL, _Http(), {"keys": {}}))
        fuentes.add(next(r for r in res if r.title.startswith("Comprobados")).source)
    assert fuentes == {"https://z.example/check"}   # último positivo por nombre, no por orden de llegada


def test_person_search_sin_resultados_no_dice_limitado() -> None:
    http = _Search(200, "<html><body>nada</body></html>")
    res = asyncio.run(search.run(Entity(E.PERSON, "Ana Ruiz"), http, {}))
    titulos = [r.title for r in res]
    assert "Sin resultados en el buscador" in titulos
    assert not any(t.startswith("El buscador limitó") for t in titulos)
    fila = next(r for r in res if r.title == "Sin resultados en el buscador")
    assert fila.kind == "data" and fila.source == "https://lite.duckduckgo.com/lite/?q=%22Ana%20Ruiz%22"
    assert fila.source_kind == "url"


def test_person_search_anomaly_y_429_si_limitan() -> None:
    for status, body in ((429, ""), (200, "<html>anomaly</html>")):
        res = asyncio.run(search.run(Entity(E.PERSON, "Ana Ruiz"), _Search(status, body), {}))
        assert any(r.title.startswith("El buscador limitó") for r in res)


def test_patched_send_sobrevive_a_ejecuciones_solapadas(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fake_send(self: httpx.AsyncClient, request: httpx.Request, *a: Any, **kw: Any) -> httpx.Response:
        return httpx.Response(200, request=request, text="{}")
    monkeypatch.setattr(httpx.AsyncClient, "send", fake_send)
    original = httpx.AsyncClient.send

    def check(nombre: str, url: str, espera: float) -> Any:
        async def f(email: str, client: Any, out: list) -> None:
            async with httpx.AsyncClient() as c:
                await asyncio.sleep(espera)
                await c.get(url)
            out.append({"name": nombre, "domain": nombre + ".example", "exists": True, "rateLimit": False})
        return f

    async def ambas() -> tuple[dict, dict]:
        # A entra primero y acaba primero (no LIFO): B sigue corriendo con el parche puesto
        a = holehe.run_holehe("ana@example.com", _Client(), (check("a", "https://a.example/ep", 0.01),))
        b = holehe.run_holehe("ana@example.com", _Client(), (check("b", "https://b.example/ep", 0.15),))
        return await asyncio.gather(a, b)

    ra, rb = asyncio.run(ambas())
    assert httpx.AsyncClient.send is original
    assert holehe._DEPTH == 0 and holehe._ORIGINAL is None
    assert ra["existe"][0]["endpoints"] == ["https://a.example/ep"]
    assert rb["existe"][0]["endpoints"] == ["https://b.example/ep"]      # B conservó el hook tras acabar A


class _Seq:
    """http falso con una respuesta por llamada: [(status, body), ...]."""

    def __init__(self, respuestas: list[tuple[int, str]]) -> None:
        self.respuestas, self.calls = list(respuestas), []

    async def request(self, method: str, url: str, **kw: Any) -> tuple[int, dict, str]:
        self.calls.append((method, url))
        st, body = self.respuestas.pop(0)
        return st, {}, body


def test_person_search_200_vacio_y_429_cita_la_que_respondio() -> None:
    http = _Seq([(200, "<html>nada</html>"), (429, "")])
    res = asyncio.run(search.run(Entity(E.PERSON, "Ana Ruiz"), http, {}))
    primera = "https://lite.duckduckgo.com/lite/?q=%22Ana%20Ruiz%22"
    assert [m for m, _ in http.calls] == ["GET", "POST"]
    vacia = next(r for r in res if r.title == "Sin resultados en el buscador")
    assert vacia.source == primera
    enlaces = [r for r in res if r.title.startswith("Buscar en")]
    assert enlaces and all(r.source == primera and r.data["consulta"] == primera for r in enlaces)
    assert not any(r.title.startswith("El buscador limitó") for r in res)
