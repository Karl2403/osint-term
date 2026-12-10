from __future__ import annotations

from ...core.models import E, Entity, Result, Sev, result
from ...core.registry import module

M = "dns.securitytrails"


@module("securitytrails", "dns", (E.DOMAIN,), "Subdominios e historial DNS (SecurityTrails)",
        requires_keys=("securitytrails",), max_depth=0)
async def run(ent: Entity, http, cfg) -> list[Result]:
    hdrs = {"APIKEY": cfg["keys"]["securitytrails"]}
    base = "https://api.securitytrails.com/v1"
    status, data = await http.json_status("GET", f"{base}/domain/{ent.value}/subdomains"
                                          "?children_only=false", headers=hdrs)
    if status in (401, 403):
        return [result(M, "dns", ent, f"clave de SecurityTrails rechazada (HTTP {status})",
                       kind="error")]
    out: list[Result] = []
    subs = (data or {}).get("subdomains") or []
    for s in subs[:150]:
        e = Entity.maybe(E.DOMAIN, f"{s}.{ent.value}")
        if e:
            out.append(result(M, "dns", ent, f"Subdominio (SecurityTrails): {e.value}",
                              kind="entity", entity=e, confidence=80))
    out.append(result(M, "dns", ent, f"SecurityTrails: {len(subs)} subdominios",
                      kind="finding", severity=Sev.LOW if subs else Sev.INFO,
                      data={"total": len(subs)}))

    status, hist = await http.json_status("GET", f"{base}/history/{ent.value}/dns/a", headers=hdrs)
    ips: set[str] = set()
    for rec in (hist or {}).get("records", [])[:50]:
        for v in rec.get("values", []):
            if v.get("ip"):
                ips.add(v["ip"])
    if ips:
        out.append(result(M, "dns", ent, f"Historial A: {len(ips)} IP distintas",
                          kind="finding", severity=Sev.LOW, data={"ips": sorted(ips)},
                          note="IPs donde estuvo alojado antes: pueden revelar el origen tras un CDN."))
    return out
