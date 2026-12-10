from __future__ import annotations

import asyncio
import json
import uuid

from ...core.models import E, Entity, Result, Sev, result
from ...core.registry import module
from ._resolver import NXDOMAIN, query

M = "dns.subdomains"
SOURCES = {
    "crt.sh": "https://crt.sh/?q=%25.{d}&output=json",
    "certspotter": "https://api.certspotter.com/v1/issuances?domain={d}&include_subdomains=true&expand=dns_names",
    "hackertarget": "https://api.hackertarget.com/hostsearch/?q={d}",
    "anubis": "https://jonlu.ca/anubis/subdomains/{d}",
}
MAX_RESOLVE = 400
MAX_ENTITIES = 120


def _parse(text: str) -> set[str]:
    names: set[str] = set()
    try:
        data = json.loads(text)
    except ValueError:
        for line in text.splitlines():
            if "," in line and "error" not in line.lower() and "API count" not in line:
                names.add(line.split(",")[0])
        return names
    items = data if isinstance(data, list) else []
    for item in items:
        if isinstance(item, str):
            names.add(item)
        elif isinstance(item, dict):
            for key in ("name_value", "dns_names", "common_name", "hostname"):
                val = item.get(key)
                if isinstance(val, list):
                    names.update(str(x) for x in val)
                elif isinstance(val, str):
                    names.update(val.split("\n"))   # crt.sh agrupa varios nombres por línea
    return names


@module("subdomains", "dns", (E.DOMAIN,),
        "Subdominios pasivos (crt.sh, certspotter, hackertarget, anubis) + resolución",
        max_depth=0)
async def run(ent: Entity, http, cfg) -> list[Result]:
    d = ent.value
    raw: set[str] = set()
    per_source: dict[str, int] = {}

    async def grab(name: str, url: str) -> None:
        status, _, text = await http.get(url.format(d=d), quiet=True, timeout=40)
        if status != 200 or not text:
            per_source[name] = -1
            return
        found = _parse(text)
        per_source[name] = len(found)
        raw.update(found)

    await asyncio.gather(*(grab(n, u) for n, u in SOURCES.items()))

    clean: set[str] = set()
    for n in raw:
        n = n.strip().lower().lstrip("*.").rstrip(".")
        if n != d and n.endswith("." + d) and "@" not in n and " " not in n:
            e = Entity.maybe(E.DOMAIN, n)
            if e and e.value != d:
                clean.add(e.value)

    out: list[Result] = []
    ok_sources = [k for k, v in per_source.items() if v >= 0]
    if not ok_sources:
        return [result(M, "dns", ent, "Ninguna fuente de subdominios respondió", kind="error")]

    # ¿Comodín? Si un nombre aleatorio resuelve, la resolución no sirve para filtrar.
    wildcard = await query(f"{uuid.uuid4().hex[:12]}.{d}", "A", 4.0)
    wildcard_ips = set(wildcard) - {NXDOMAIN}

    sem = asyncio.Semaphore(40)
    alive: dict[str, list[str]] = {}

    async def resolve(name: str) -> None:
        async with sem:
            ips = [x for x in await query(name, "A", 4.0) if x != NXDOMAIN]
            if ips and not (wildcard_ips and set(ips) <= wildcard_ips):
                alive[name] = ips

    ordered = sorted(clean, key=lambda n: (n.count("."), n))
    await asyncio.gather(*(resolve(n) for n in ordered[:MAX_RESOLVE]))

    for n in sorted(alive)[:MAX_ENTITIES]:
        out.append(result(M, "dns", ent, f"Subdominio activo: {n}", kind="entity",
                          entity=Entity(E.DOMAIN, n), data={"A": alive[n]}, confidence=90))
    dead = sorted(set(ordered) - set(alive))
    out.append(result(M, "dns", ent,
                      f"{len(clean)} subdominios únicos · {len(alive)} resuelven · "
                      f"fuentes: {', '.join(ok_sources)}",
                      kind="finding", severity=Sev.LOW if clean else Sev.INFO,
                      data={"por_fuente": per_source, "activos": sorted(alive),
                            "sin_resolver": dead[:300],
                            "nota": "solo se resuelven los primeros %d" % MAX_RESOLVE
                            if len(clean) > MAX_RESOLVE else ""},
                      note="Cada subdominio es una superficie de ataque; los que no resuelven "
                           "son históricos o internos.", confidence=85))
    return out
