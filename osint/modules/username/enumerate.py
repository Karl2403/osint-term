from __future__ import annotations

import asyncio

from ...core.models import E, Entity, Result, Sev, result
from ...core.registry import module
from ...core.util import load_json

M = "username.enumerate"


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
            conf = int(site.get("confidence", 70))
            out.append(result(M, "username", ent, f"Cuenta en {site['name']}", kind="finding",
                              severity=Sev.LOW, source=site.get("profile", url).format(u=u),
                              confidence=conf))

    await asyncio.gather(*(check(s) for s in sites))
    out.sort(key=lambda r: -r.confidence)
    out.append(result(M, "username", ent,
                      f"{len(out)} coincidencias de {len(sites)} sitios"
                      + (f" ({len(unknown)} sin respuesta)" if unknown else ""),
                      data={"hits": [r.title for r in out], "sin_respuesta": unknown},
                      note="Un alias coincidente no garantiza que sea la misma persona: "
                           "contrasta foto, bio y fechas."))
    return out
