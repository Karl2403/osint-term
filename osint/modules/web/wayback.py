from __future__ import annotations

import asyncio
import json
from collections import Counter
from urllib.parse import urlsplit

from ...core.models import E, Entity, Result, Sev, result
from ...core.registry import module

M = "web.wayback"
# El CDX tarda entre 7 y 36 s en responder la misma consulta (medido 2026-12-10).
# Presupuesto = 60 % de module_timeout (90 s con los 150 s por defecto); cada intento recibe lo que
# queda tras las esperas, con tope de 40 s. Ver docs/decisiones/0001-wayback-presupuesto.md.
# TODO(ADR 0004): sin ``collapse=urlkey`` por 0001. Si test_wayback_latencia_collapse (network)
# mide < 15 s con collapse en tres ejecuciones seguidas, abrir el ADR 0004 y activarlo.
RETRIES, BACKOFF = 1, (2.0,)
BUDGET_FRACTION, TRY_CAP = 0.6, 40.0


def presupuesto(cfg: dict) -> tuple[float, float]:
    """(timeout por intento, presupuesto total) derivados de ``module_timeout``."""
    budget = float(cfg.get("module_timeout", 150)) * BUDGET_FRACTION
    per_try = (budget - sum(BACKOFF[:RETRIES])) / (RETRIES + 1)
    return max(1.0, min(TRY_CAP, per_try)), budget
INTERESTING = (".sql", ".bak", ".zip", ".tar", ".gz", ".env", ".log", ".conf", ".config", ".old",
               ".xls", ".xlsx", ".doc", ".docx", ".pdf", ".csv", ".json", ".xml", ".yml", ".key")


@module("wayback", "web", (E.DOMAIN,), "URLs históricas en Internet Archive (CDX)", max_depth=0)
async def run(ent: Entity, http, cfg) -> list[Result]:
    try_timeout, budget = presupuesto(cfg)
    base = ent.value.removeprefix("www.")      # matchType=domain con www. solo vería ese subárbol
    url = (f"https://web.archive.org/cdx/search/cdx?url={base}&matchType=domain&output=json"
           "&fl=original,timestamp,statuscode&limit=1500")
    try:
        status, _, text = await asyncio.wait_for(
            http.get(url, timeout=try_timeout, quiet=True, retries=RETRIES, backoff=BACKOFF),
            timeout=budget)
    except TimeoutError:
        return [result(M, "web", ent, f"Internet Archive no respondió en {budget:.0f} s",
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
        if host != base:
            e = Entity.maybe(E.DOMAIN, host)
            if e and (e.value == base or e.value.endswith("." + base)):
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
                      source=f"https://web.archive.org/web/*/{base}*"))
    return out
