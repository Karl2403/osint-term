from __future__ import annotations

from urllib.parse import quote

from ...core.models import E, Entity, Result, Sev, result
from ...core.registry import module

M = "web.urlscan"


@module("urlscan", "web", (E.DOMAIN, E.IP), "Escaneos públicos en urlscan.io (IPs, servidores, capturas)",
        max_depth=1)
async def run(ent: Entity, http, cfg) -> list[Result]:
    q = f'page.ip:"{ent.value}"' if ent.type is E.IP else f"page.domain:{ent.value}"
    hdrs = {"API-Key": cfg["keys"]["urlscan"]} if cfg["keys"].get("urlscan") else {}
    status, data = await http.json_status(
        "GET", f"https://urlscan.io/api/v1/search/?q={quote(q)}&size=50", headers=hdrs)
    if status == 429:
        return [result(M, "web", ent, "urlscan: límite de consultas alcanzado", kind="error")]
    if status != 200 or not isinstance(data, dict):
        return [result(M, "web", ent, f"urlscan no disponible (HTTP {status})", kind="error")]
    items = data.get("results") or []
    if not items:
        return [result(M, "web", ent, "urlscan: sin escaneos públicos")]
    ips, servers, hosts, countries, asns = set(), set(), set(), set(), set()
    for it in items:
        page = it.get("page") or {}
        if page.get("ip"):
            ips.add(page["ip"])
        if page.get("server"):
            servers.add(page["server"])
        if page.get("domain"):
            hosts.add(page["domain"].lower())
        if page.get("country"):
            countries.add(page["country"])
        if page.get("asnname"):
            asns.add(page["asnname"])
    out = [result(M, "web", ent, f"urlscan: {data.get('total', len(items))} escaneos · "
                                 f"{len(ips)} IP · servidores {', '.join(sorted(servers))[:60] or '?'}",
                  kind="finding", severity=Sev.LOW, confidence=80,
                  data={"ips": sorted(ips), "servidores": sorted(servers), "hosts": sorted(hosts),
                        "paises": sorted(countries), "redes": sorted(asns),
                        "ultimos": [(i.get("task") or {}).get("url") for i in items[:15]],
                        "capturas": [i.get("screenshot") for i in items[:5] if i.get("screenshot")]},
                  source=f"https://urlscan.io/search/#{quote(q)}",
                  note="Escaneos que otras personas han hecho de esta web: muestran IPs y "
                       "servidores reales en distintas fechas.")]
    if ent.type is E.DOMAIN:
        for ip in sorted(ips)[:10]:
            e = Entity.maybe(E.IP, ip)
            if e:
                out.append(result(M, "web", ent, f"IP de la web según urlscan: {ip}", kind="entity",
                                  entity=e, confidence=75))
        for h in sorted(hosts)[:30]:
            e = Entity.maybe(E.DOMAIN, h)
            if e and e.value != ent.value and e.value.endswith("." + ent.value):
                out.append(result(M, "web", ent, f"Subdominio visto por urlscan: {e.value}",
                                  kind="entity", entity=e, confidence=75))
    else:
        for h in sorted(hosts)[:15]:
            e = Entity.maybe(E.DOMAIN, h)
            if e:
                out.append(result(M, "web", ent, f"Dominio servido desde esta IP: {e.value}",
                                  kind="entity", entity=e, confidence=70))
    return out
