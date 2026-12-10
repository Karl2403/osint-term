from __future__ import annotations

from ...core.models import E, Entity, Result, Sev, result
from ...core.registry import module
from ...core.util import is_public_ip

M = "ip.censys"


@module("censys", "ip", (E.IP,), "Servicios expuestos según Censys",
        requires_keys=("censys_id", "censys_secret"))
async def run(ent: Entity, http, cfg) -> list[Result]:
    if not is_public_ip(ent.value):
        return []
    auth = (cfg["keys"]["censys_id"], cfg["keys"]["censys_secret"])
    status, data = await http.json_status("GET", f"https://search.censys.io/api/v2/hosts/{ent.value}",
                                          auth=auth)
    if status in (401, 403):
        return [result(M, "ip", ent, f"credenciales de Censys rechazadas (HTTP {status})",
                       kind="error")]
    if status == 404:
        return [result(M, "ip", ent, "Censys: IP sin datos")]
    if not isinstance(data, dict) or "result" not in data:
        return [result(M, "ip", ent, f"Censys no disponible (HTTP {status})", kind="error")]
    r = data["result"]
    services = r.get("services") or []
    src = f"https://search.censys.io/hosts/{ent.value}"
    out = [result(M, "ip", ent, f"Censys: {len(services)} servicio(s) · "
                                f"{(r.get('autonomous_system') or {}).get('name', '')}",
                  kind="finding", severity=Sev.LOW, source=src, confidence=90,
                  data={"location": r.get("location"), "as": r.get("autonomous_system"),
                        "os": r.get("operating_system")})]
    for s in services[:30]:
        sw = ", ".join(f"{x.get('vendor', '')} {x.get('product', '')} {x.get('version', '')}".strip()
                       for x in (s.get("software") or [])[:3])
        out.append(result(M, "ip", ent, f"Servicio {s.get('port')}/{s.get('service_name')} {sw}".strip(),
                          kind="finding", severity=Sev.LOW, source=src, confidence=85))
    for h in (r.get("dns") or {}).get("names", [])[:20]:
        e = Entity.maybe(E.DOMAIN, h)
        if e:
            out.append(result(M, "ip", ent, f"Nombre (Censys): {e.value}", kind="entity", entity=e))
    return out
