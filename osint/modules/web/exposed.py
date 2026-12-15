from __future__ import annotations

import asyncio
import re
import uuid

from ...core.models import E, Entity, Result, Sev, result
from ...core.registry import module

M = "web.exposed"

# ruta -> (severidad, validador del contenido: evita falsos positivos de páginas "soft 404")
PATHS: dict[str, tuple[Sev, str]] = {
    "/.git/config": (Sev.HIGH, r"\[core\]|\[remote "),
    "/.git/HEAD": (Sev.HIGH, r"^ref: refs/"),
    "/.svn/entries": (Sev.HIGH, r"^\d+\s*$|svn"),
    "/.env": (Sev.CRIT, r"(?m)^[A-Z_][A-Z0-9_]*\s*=\s*\S"),
    "/.env.local": (Sev.CRIT, r"(?m)^[A-Z_][A-Z0-9_]*\s*=\s*\S"),
    "/.htaccess": (Sev.MED, r"(?i)rewriteengine|deny from|options |authtype"),
    "/.htpasswd": (Sev.CRIT, r"^[\w.-]+:\$?[\w./$]+"),
    "/.DS_Store": (Sev.LOW, r"Bud1"),
    "/wp-config.php.bak": (Sev.CRIT, r"DB_PASSWORD|DB_NAME"),
    "/wp-config.php~": (Sev.CRIT, r"DB_PASSWORD|DB_NAME"),
    "/config.php.bak": (Sev.HIGH, r"<\?php|password"),
    "/backup.sql": (Sev.CRIT, r"(?i)insert into|create table"),
    "/dump.sql": (Sev.CRIT, r"(?i)insert into|create table"),
    "/database.sql": (Sev.CRIT, r"(?i)insert into|create table"),
    "/phpinfo.php": (Sev.MED, r"phpinfo\(\)|PHP Version"),
    "/info.php": (Sev.MED, r"phpinfo\(\)|PHP Version"),
    "/server-status": (Sev.MED, r"Apache Server Status"),
    "/server-info": (Sev.MED, r"Apache Server Information"),
    "/.well-known/openid-configuration": (Sev.INFO, r"\"issuer\""),
    "/swagger.json": (Sev.LOW, r"\"swagger\"|\"openapi\""),
    "/v2/api-docs": (Sev.LOW, r"\"swagger\""),
    "/openapi.json": (Sev.LOW, r"\"openapi\""),
    "/actuator/env": (Sev.HIGH, r"propertySources|activeProfiles"),
    "/actuator/health": (Sev.LOW, r"\"status\""),
    "/debug/pprof/": (Sev.MED, r"pprof"),
    "/.vscode/sftp.json": (Sev.CRIT, r"\"password\"|\"host\""),
    "/docker-compose.yml": (Sev.HIGH, r"(?m)^services:|^version:"),
    "/composer.json": (Sev.LOW, r"\"require\""),
    "/package.json": (Sev.LOW, r"\"dependencies\"|\"name\""),
    "/crossdomain.xml": (Sev.LOW, r"allow-access-from domain=\"\*\""),
    "/wp-json/wp/v2/users": (Sev.MED, r"\"slug\""),
    "/xmlrpc.php": (Sev.LOW, r"XML-RPC server accepts POST requests only"),
    "/admin/": (Sev.LOW, r"(?i)<form[^>]+(password|login)|type=[\"']password"),
    "/phpmyadmin/": (Sev.MED, r"phpMyAdmin"),
}


@module("exposed", "web", (E.DOMAIN,), "Rutas y archivos sensibles expuestos (.git, .env, backups…)",
        passive=False, max_depth=1)
async def run(ent: Entity, http, cfg) -> list[Result]:
    base = ""
    for scheme in ("https", "http"):
        st, _, _ = await http.get(f"{scheme}://{ent.value}/", quiet=True, retries=1)
        if st:
            base = f"{scheme}://{ent.value}"
            break
    if not base:
        return []
    # Huella de la página de error del sitio
    _, _, notfound = await http.get(f"{base}/{uuid.uuid4().hex}.txt", quiet=True, use_cache=False)

    out: list[Result] = []
    sem = asyncio.Semaphore(6)

    async def probe(path: str, sev: Sev, rx: str) -> None:
        async with sem:
            st, _hdrs, body = await http.get(f"{base}{path}", quiet=True, retries=0)
        if st != 200 or not body or body == notfound:
            return
        if not re.search(rx, body[:20000]):
            return
        if path == "/wp-json/wp/v2/users":
            users = re.findall(r'"slug":"([^"]+)"', body)
            out.append(result(M, "web", ent, f"Expuesto: usuarios de WordPress ({', '.join(users[:8])})",
                              kind="finding", severity=sev, source=f"{base}{path}",
                              data={"usuarios": users}, confidence=95))
            for u in users[:5]:
                e = Entity.maybe(E.USERNAME, u)
                if e:
                    out.append(result(M, "web", ent, f"Usuario WordPress: {e.value}", kind="entity",
                                      entity=e, confidence=80))
            return
        sample = body[:300] if sev in (Sev.INFO, Sev.LOW, Sev.MED) else "(contenido sensible omitido)"
        out.append(result(M, "web", ent, f"Expuesto: {path}", kind="finding", severity=sev,
                          data={"size": len(body), "muestra": sample}, source=f"{base}{path}",
                          confidence=90))

    await asyncio.gather(*(probe(p, s, rx) for p, (s, rx) in PATHS.items()))
    out.append(result(M, "web", ent, f"Comprobadas {len(PATHS)} rutas sensibles · {len(out)} expuestas",
                      data={"rutas": list(PATHS)}))
    return out
