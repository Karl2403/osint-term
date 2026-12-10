from __future__ import annotations

from ...core.models import E, Entity, Result, Sev, result
from ...core.registry import module
from ...core.util import is_public_ip

M = "ip.shodan"


@module("shodan", "ip", (E.IP,), "Servicios, banners y CVE (API de Shodan)", requires_keys=("shodan",))
async def run(ent: Entity, http, cfg) -> list[Result]:
    if not is_public_ip(ent.value):
        return []
    status, data = await http.json_status(
        "GET", f"https://api.shodan.io/shodan/host/{ent.value}?key={cfg['keys']['shodan']}")
    if status == 404:
        return [result(M, "ip", ent, "Shodan: IP sin datos")]
    if status in (401, 403):
        return [result(M, "ip", ent, f"clave de Shodan rechazada o sin créditos (HTTP {status})",
                       kind="error")]
    if not isinstance(data, dict) or status != 200:
        return [result(M, "ip", ent, f"Shodan no disponible (HTTP {status})", kind="error")]
    src = f"https://www.shodan.io/host/{ent.value}"
    out = [result(M, "ip", ent, f"Shodan: {data.get('org')} · {data.get('os') or 'SO ?'} · "
                                f"puertos {data.get('ports')}",
                  kind="finding", severity=Sev.LOW, source=src, confidence=90,
                  data={k: data.get(k) for k in ("org", "isp", "asn", "os", "ports", "hostnames",
                                                 "domains", "tags", "last_update")})]
    for svc in (data.get("data") or [])[:30]:
        prod = " ".join(x for x in (svc.get("product"), svc.get("version")) if x)
        out.append(result(M, "ip", ent, f"Servicio {svc.get('port')}/{svc.get('transport')}"
                                        f" {prod}".strip(),
                          kind="finding", severity=Sev.LOW, source=src, confidence=85,
                          data={"banner": (svc.get("data") or "")[:300], "cpe": svc.get("cpe")}))
    vulns = data.get("vulns") or []
    if vulns:
        out.append(result(M, "ip", ent, f"{len(vulns)} CVE según Shodan: {', '.join(list(vulns)[:8])}",
                          kind="finding", severity=Sev.HIGH, data={"vulns": list(vulns)},
                          source=src, confidence=65))
    for h in (data.get("hostnames") or [])[:8]:
        e = Entity.maybe(E.DOMAIN, h)
        if e:
            out.append(result(M, "ip", ent, f"Nombre (Shodan): {e.value}", kind="entity", entity=e))
    return out
