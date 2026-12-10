from __future__ import annotations

import asyncio

import dns.query
import dns.zone

from ...core.models import E, Entity, Result, Sev, result
from ...core.registry import module
from ._resolver import NXDOMAIN, query

M = "dns.axfr"


def _xfr(ip: str, domain: str) -> list[str]:
    zone = dns.zone.from_xfr(dns.query.xfr(ip, domain, timeout=8, lifetime=20))
    return [n.to_text() for n in zone.nodes]


@module("axfr", "dns", (E.DOMAIN,), "Transferencia de zona AXFR en cada servidor NS",
        passive=False, max_depth=1)
async def run(ent: Entity, http, cfg) -> list[Result]:
    ns = [n.rstrip(".") for n in await query(ent.value, "NS") if n != NXDOMAIN]
    if not ns:
        return []
    out: list[Result] = []
    refused: list[str] = []
    for host in ns:
        ips = [i for i in await query(host, "A") if i != NXDOMAIN]
        if not ips:
            continue
        try:
            names = await asyncio.to_thread(_xfr, ips[0], ent.value)
        except Exception:  # noqa: BLE001 - denegado / timeout es lo esperado
            refused.append(host)
            continue
        out.append(result(M, "dns", ent, f"AXFR abierto en {host}", kind="finding",
                          severity=Sev.HIGH, confidence=99,
                          data={"ns": host, "ip": ips[0], "records": len(names),
                                "nombres": names[:500]}))
        for n in names[:300]:
            if n != "@" and not n.startswith("*"):
                sub = Entity.maybe(E.DOMAIN, f"{n}.{ent.value}")
                if sub:
                    out.append(result(M, "dns", ent, f"Nombre de zona: {sub.value}",
                                      kind="entity", entity=sub, confidence=99))
        break
    if not out:
        out.append(result(M, "dns", ent, f"AXFR denegado en {len(refused)} servidor(es) NS",
                          data={"ns": refused},
                          note="Correcto: los servidores no entregan la zona completa."))
    return out
