from __future__ import annotations

from urllib.parse import quote_plus

from ...core.models import E, Entity, Result, Sev, result
from ...core.registry import module

M = "leak.dorks"
SITES = "site:pastebin.com OR site:ghostbin.site OR site:rentry.co OR site:justpaste.it OR site:gist.github.com OR site:controlc.com"


@module("dorks", "leak", (E.DOMAIN, E.EMAIL, E.USERNAME), "Búsquedas de filtraciones en pastes, código y trackers",
        max_depth=0)
async def run(ent: Entity, http, cfg) -> list[Result]:
    v = ent.value
    q = {
        "Pastes": f'"{v}" ({SITES})',
        "Código en GitHub": f"https://github.com/search?q=%22{quote_plus(v)}%22&type=code",
        "Trello/Docs públicos": f'"{v}" (site:trello.com OR site:docs.google.com OR site:notion.site)',
        "Contraseñas": f'"{v}" (password OR contraseña OR passwd OR "api_key")',
    }
    if ent.type is E.DOMAIN:
        q["Buckets S3/Azure"] = f'"{v}" (site:s3.amazonaws.com OR site:blob.core.windows.net OR site:storage.googleapis.com)'
        q["Correos del dominio"] = f'"@{v}" -site:{v}'
    out = []
    for name, query in q.items():
        url = query if query.startswith("http") else f"https://www.google.com/search?q={quote_plus(query)}"
        out.append(result(M, "leak", ent, f"Dork [{name}]", source=url, severity=Sev.INFO,
                          confidence=50, data={"consulta": query}))
    return out
