from __future__ import annotations

import asyncio
import json

from osint.core.models import E, Entity
from osint.modules.username import enumerate as en


class Http:
    def __init__(self, respuestas):
        self.respuestas = respuestas

    async def get(self, url, **kw):
        for k, v in self.respuestas.items():
            if k in url:
                return v
        return 404, {}, ""


SITES = [
    {"name": "ConMarcador", "url": "https://a.test/{u}", "profile": "https://a.test/{u}",
     "status": 200, "present": "perfil-de", "confidence": 90},
    {"name": "Api", "url": "https://api.b.test/{u}", "profile": "https://b.test/{u}",
     "status": 200, "confidence": 95},
    {"name": "Generico", "url": "https://c.test/{u}", "profile": "https://c.test/{u}",
     "status": 200, "confidence": 90},
]


def correr(monkeypatch, respuestas):
    monkeypatch.setattr(en, "load_json", lambda *_: SITES)
    return asyncio.run(en.run(Entity(E.USERNAME, "karl"), Http(respuestas), {}))


def test_200_generico_baja_a_40_y_debil(monkeypatch):
    res = correr(monkeypatch, {"a.test": (200, {}, "<html>perfil-de karl</html>"),
                               "api.b.test": (200, {}, json.dumps({"login": "karl"})),
                               "c.test": (200, {}, "<html>Bienvenido karl</html>")})
    por = {r.title.split(" en ")[-1].split(" (")[0]: r for r in res if r.kind == "finding"}
    assert por["ConMarcador"].confidence == 90 and not por["ConMarcador"].data.get("debil")
    assert por["Api"].confidence == 95
    gen = por["Generico"]
    assert gen.confidence == 40 and gen.data["debil"] is True
    assert gen.source == "https://c.test/karl"            # la procedencia sigue siendo obligatoria
    resumen = next(r for r in res if r.kind != "finding")
    assert resumen.title.startswith("2 coincidencias de 3 sitios, 1 débiles")


def test_json_que_no_nombra_al_usuario_es_debil(monkeypatch):
    res = correr(monkeypatch, {"api.b.test": (200, {}, json.dumps({"error": "x"}))})
    api = next(r for r in res if "Api" in r.title)
    assert api.data["debil"] is True and api.confidence == 40


def test_alias_inexistente_no_da_cuentas(monkeypatch):
    res = correr(monkeypatch, {})
    assert [r for r in res if r.kind == "finding"] == []
