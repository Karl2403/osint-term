from __future__ import annotations

import asyncio

from ...core.models import E, Entity, Result, Sev, result
from ...core.registry import module
from ...core.util import load_json, parse_json

M = "username.enumerate"
DEBIL_CONF = 40


def verificado(site: dict, user: str, text: str) -> bool:
    """¿La respuesta prueba que la cuenta existe? Sí con marcador ``present``/``absent`` del sitio
    o con un JSON que nombra al usuario. Un 200 genérico (HTML sin marcador) no lo prueba."""
    if site.get("present") or site.get("absent"):
        return True
    data = parse_json(text)
    return isinstance(data, (dict, list)) and user.lower() in text.lower()


@module("enumerate", "username", (E.USERNAME,), "Enumeración del alias en ~25 plataformas")
async def run(ent: Entity, http, cfg) -> list[Result]:
    sites = load_json("sites.json", [])
    u = ent.value
    out: list[Result] = []
    unknown: list[str] = []

    async def check(site: dict) -> None:
        url = site["url"].format(u=u)
        status, _, text = await http.get(url, quiet=True, retries=1)
        if status in (0, 403, 429, 503):
            unknown.append(site["name"])
            return
        ok = status == site.get("status", 200)
        if ok and site.get("present") and site["present"] not in text:
            ok = False
        if ok and site.get("absent") and site["absent"] in text:
            ok = False
        if ok:
            fuente = site.get("profile", url).format(u=u)
            if verificado(site, u, text):
                out.append(result(M, "username", ent, f"Cuenta en {site['name']}", kind="finding",
                                  severity=Sev.LOW, source=fuente,
                                  confidence=int(site.get("confidence", 70))))
            else:
                out.append(result(M, "username", ent, f"Posible cuenta en {site['name']} (sin verificar)",
                                  kind="finding", severity=Sev.INFO, source=fuente,
                                  confidence=DEBIL_CONF, data={"debil": True},
                                  note="El sitio respondió 200 pero sin marcador de presencia ni contenido "
                                       "que nombre al usuario: puede ser una página genérica."))

    await asyncio.gather(*(check(s) for s in sites))
    out.sort(key=lambda r: -r.confidence)
    debiles = sum(1 for r in out if r.data.get("debil"))
    out.append(result(M, "username", ent,
                      f"{len(out) - debiles} coincidencias de {len(sites)} sitios"
                      + (f", {debiles} débiles" if debiles else "")
                      + (f" ({len(unknown)} sin respuesta)" if unknown else ""),
                      data={"hits": [r.title for r in out], "sin_respuesta": unknown},
                      note="Un alias coincidente no garantiza que sea la misma persona: "
                           "contrasta foto, bio y fechas."))
    return out
