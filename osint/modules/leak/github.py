from __future__ import annotations

from urllib.parse import quote

from ...core.models import E, Entity, Result, Sev, result
from ...core.registry import module

M = "leak.github"


@module("github", "leak", (E.DOMAIN, E.EMAIL), "Menciones en código público de GitHub (requiere token)",
        requires_keys=("github",), max_depth=0)
async def run(ent: Entity, http, cfg) -> list[Result]:
    status, data = await http.json_status(
        "GET", f"https://api.github.com/search/code?q={quote(chr(34) + ent.value + chr(34))}&per_page=30",
        headers={"Authorization": f"Bearer {cfg['keys']['github']}",
                 "Accept": "application/vnd.github+json"})
    if status in (401, 403):
        return [result(M, "leak", ent, f"token de GitHub rechazado o limitado (HTTP {status})", kind="error")]
    if not isinstance(data, dict):
        return [result(M, "leak", ent, f"GitHub no disponible (HTTP {status})", kind="error")]
    items = data.get("items") or []
    out = [result(M, "leak", ent, f"{data.get('total_count', 0)} ficheros de código mencionan {ent.value}",
                  kind="finding", severity=Sev.MED if items else Sev.INFO, confidence=80,
                  source=f"https://github.com/search?q=%22{quote(ent.value)}%22&type=code",
                  note="Código público que menciona al objetivo: revisa si incluye credenciales o configuraciones.")]
    sensitive = ("config", ".env", "secret", "password", "credential", "settings", ".yml", ".yaml", ".json", ".ini")
    for it in items[:30]:
        path = it.get("path", "")
        sev = Sev.MED if any(s in path.lower() for s in sensitive) else Sev.LOW
        out.append(result(M, "leak", ent, f"Código: {(it.get('repository') or {}).get('full_name')}/{path}",
                          kind="finding", severity=sev, source=it.get("html_url"), confidence=70))
    return out
