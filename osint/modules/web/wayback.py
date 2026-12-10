from __future__ import annotations

import asyncio
import json
from collections import Counter
from urllib.parse import urlsplit

from ...core.models import E, Entity, Result, Sev, result
from ...core.registry import module

M = "web.wayback"
# El CDX tarda entre 7 y 36 s en responder la misma consulta (medido 2026-12-10).
# 2 intentos × 40 s + 2 s de espera = 82 s como máximo, dentro del presupuesto de 90 s.
# Ver docs/decisiones/0001-wayback-presupuesto.md.
TRY_TIMEOUT, RETRIES, BACKOFF, BUDGET = 40.0, 1, (2.0,), 90.0
INTERESTING = (".sql", ".bak", ".zip", ".tar", ".gz", ".env", ".log", ".conf", ".config", ".old",
               ".xls", ".xlsx", ".doc", ".docx", ".pdf", ".csv", ".json", ".xml", ".yml", ".key")


@module("wayback", "web", (E.DOMAIN,), "URLs históricas en Internet Archive (CDX)", max_depth=0)
async def run(ent: Entity, http, cfg) -> list[Result]:
    url = ("https://web.archive.org/cdx/search/cdx?url={d}&matchType=domain&output=json"
           "&fl=original,timestamp,statuscode&limit=1500").format(d=ent.value)
    try:
        status, _, text = await asyncio.wait_for(
            http.get(url, timeout=TRY_TIMEOUT, quiet=True, retries=RETRIES, backoff=BACKOFF),
            timeout=BUDGET)
    except asyncio.TimeoutError:
        return [result(M, "web", ent, f"Internet Archive no respondió en {BUDGET:.0f} s",
                       kind="error")]
    if status != 200 or not text.strip().startswith("["):
        return [result(M, "web", ent, f"Internet Archive no respondió (HTTP {status})", kind="error")]
    try:
        rows = json.loads(text)[1:]
    except ValueError:
        return [result(M, "web", ent, "respuesta CDX no válida", kind="error")]
    out: list[Result] = []
    hosts: Counter = Counter()
    params: list[str] = []
    files: list[str] = []
    years: Counter = Counter()
    for row in rows:
        if len(row) < 3:
            continue
        original, ts = row[0], row[1]
        years[ts[:4]] += 1
        try:
            p = urlsplit(original if "://" in original else "http://" + original)
        except ValueError:
            continue
        if p.hostname:
            hosts[p.hostname.lower().removeprefix("www.")] += 1
        if p.query and len(params) < 200:
            params.append(original)
        if p.path.lower().endswith(INTERESTING) and len(files) < 200:
            files.append(f"https://web.archive.org/web/{ts}/{original}")

    for host in sorted(hosts):
        if host != ent.value:
            e = Entity.maybe(E.DOMAIN, host)
            if e and (e.value == ent.value or e.value.endswith("." + ent.value)):
                out.append(result(M, "web", ent, f"Host histórico: {e.value}", kind="entity",
                                  entity=e, confidence=70))
    if params:
        names = Counter(k.split("=")[0] for u in params for k in urlsplit(u).query.split("&") if k)
        out.append(result(M, "web", ent, f"{len(params)} URL con parámetros archivadas",
                          kind="finding", severity=Sev.LOW,
                          data={"parametros": dict(names.most_common(40)), "ejemplos": params[:60]}))
    if files:
        out.append(result(M, "web", ent, f"{len(files)} ficheros interesantes archivados (docs, backups…)",
                          kind="finding", severity=Sev.MED, data={"ficheros": files[:100]},
                          note="Documentos o copias que estuvieron publicados: pueden contener "
                               "metadatos o datos sensibles aunque ya no estén en la web."))
    out.append(result(M, "web", ent, f"{len(rows)} URLs archivadas"
                                     + (f" ({min(years)}–{max(years)})" if years else ""),
                      data={"total": len(rows), "por_año": dict(sorted(years.items()))},
                      source=f"https://web.archive.org/web/*/{ent.value}*"))
    return out
