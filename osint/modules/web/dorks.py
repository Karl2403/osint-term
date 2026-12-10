from __future__ import annotations

from urllib.parse import quote_plus

from ...core.models import E, Entity, Result, Sev, result
from ...core.registry import module
from ...core.util import load_json

M = "web.dorks"


@module("dorks", "web", (E.DOMAIN,), "Google dorks preparados (documentos, paneles, credenciales)",
        max_depth=0)
async def run(ent: Entity, http, cfg) -> list[Result]:
    out: list[Result] = []
    for group, queries in load_json("dorks.json", {}).items():
        for q in queries:
            q = q.format(d=ent.value)
            out.append(result(M, "web", ent, f"Dork [{group}]: {q}", severity=Sev.INFO,
                              source=f"https://www.google.com/search?q={quote_plus(q)}",
                              confidence=50))
    return out
