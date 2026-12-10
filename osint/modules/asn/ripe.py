from __future__ import annotations

import asyncio

from ...core.models import E, Entity, Result, result
from ...core.registry import module

M = "asn.ripe"


@module("ripe", "asn", (E.ASN,), "Titular del ASN y prefijos anunciados (RIPEstat)")
async def run(ent: Entity, http, cfg) -> list[Result]:
    base = "https://stat.ripe.net/data/{}/data.json?resource=" + ent.value
    overview, prefixes = await asyncio.gather(
        http.get_json(base.format("as-overview")),
        http.get_json(base.format("announced-prefixes")))
    if not overview or "data" not in overview:
        return [result(M, "asn", ent, "RIPEstat sin datos", kind="error")]
    holder = overview["data"].get("holder") or "?"
    pref = [p.get("prefix") for p in ((prefixes or {}).get("data") or {}).get("prefixes", [])]
    v4 = [p for p in pref if p and ":" not in p]
    v6 = [p for p in pref if p and ":" in p]
    return [result(M, "asn", ent, f"{ent.value}: {holder} · {len(v4)} prefijos IPv4, {len(v6)} IPv6",
                   kind="finding", confidence=95,
                   data={"titular": holder, "ipv4": v4[:200], "ipv6": v6[:100],
                         "anunciado": overview["data"].get("announced")},
                   source=f"https://bgp.he.net/{ent.value}",
                   note="Bloques de IP que anuncia esta organización: delimitan su infraestructura.")]
