from __future__ import annotations

import asyncio
from urllib.parse import quote

from ...core.models import E, Entity, Result, Sev, result
from ...core.registry import module
from ...core.util import load_json, parse_json

M = "email.holehe"


@module("holehe", "email", (E.EMAIL,), "Servicios donde el correo tiene cuenta (comprobaciones sin login)")
async def run(ent: Entity, http, cfg) -> list[Result]:
    out: list[Result] = []
    checked: list[str] = []

    async def probe(site: dict) -> None:
        url = site["url"].format(e=quote(ent.value))
        status, _, body = await http.request(site.get("method", "GET"), url,
                                             body=site.get("body"), quiet=True)
        if status == 0 or status == 429:
            return
        checked.append(site["name"])
        hit = False
        if site.get("present") and site["present"] in body:
            hit = True
        if site.get("absent") and site["absent"] in body:
            hit = False
        if hit:
            out.append(result(M, "email", ent, f"Registrado en {site['name']}", kind="finding",
                              severity=Sev.LOW, source=site.get("profile", "").format(e=ent.value)
                              or None, confidence=int(site.get("confidence", 80))))
            if site.get("username_key"):
                data = parse_json(body) or {}
                for user in (data.get("users") or [])[:3]:
                    name = user.get(site["username_key"])
                    u = Entity.maybe(E.USERNAME, name) if name else None
                    if u:
                        out.append(result(M, "email", ent, f"Usuario en {site['name']}: {u.value}",
                                          kind="entity", entity=u, confidence=85))

    await asyncio.gather(*(probe(s) for s in load_json("registros.json", [])))

    if cfg["keys"].get("github"):
        status, data = await http.json_status(
            "GET", f"https://api.github.com/search/users?q={quote(ent.value)}+in:email",
            headers={"Authorization": f"Bearer {cfg['keys']['github']}"})
        if status == 200:
            checked.append("GitHub")
        elif status in (401, 403):
            out.append(result(M, "email", ent, f"token de GitHub rechazado (HTTP {status})", kind="error"))
        for item in ((data or {}).get("items") or [])[:3]:
            u = Entity.maybe(E.USERNAME, item.get("login", ""))
            if u:
                out.append(result(M, "email", ent, f"Registrado en GitHub como {u.value}",
                                  kind="entity", entity=u, source=item.get("html_url"),
                                  confidence=95))
    out.append(result(M, "email", ent, f"Comprobados {len(checked)} servicios",
                      data={"servicios": sorted(checked)}))
    return out
