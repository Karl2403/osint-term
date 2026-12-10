from __future__ import annotations

from ...core.models import E, Entity, Result, Sev, result
from ...core.registry import module
from ...core.util import is_public_ip

M = "ip.internetdb"


@module("internetdb", "ip", (E.IP,), "Puertos, CVE y nombres vistos por Shodan (InternetDB, sin clave)")
async def run(ent: Entity, http, cfg) -> list[Result]:
    if not is_public_ip(ent.value):
        return []
    status, data = await http.json_status("GET", f"https://internetdb.shodan.io/{ent.value}")
    if status == 404:
        return [result(M, "ip", ent, "Shodan InternetDB: sin datos para esta IP")]
    if not isinstance(data, dict) or status != 200:
        return [result(M, "ip", ent, f"InternetDB no disponible (HTTP {status})", kind="error")]
    ports = data.get("ports") or []
    vulns = data.get("vulns") or []
    src = f"https://www.shodan.io/host/{ent.value}"
    out = [result(M, "ip", ent, f"Shodan ve {len(ports)} puerto(s): {', '.join(map(str, ports[:20]))}",
                  kind="finding", severity=Sev.LOW if ports else Sev.INFO,
                  data={"ports": ports, "cpes": data.get("cpes"), "tags": data.get("tags")},
                  source=src, confidence=85,
                  note="Puertos observados por Shodan en sus escaneos, sin tocar el objetivo.")]
    if vulns:
        out.append(result(M, "ip", ent, f"{len(vulns)} CVE asociadas: {', '.join(vulns[:8])}",
                          kind="finding", severity=Sev.HIGH, data={"vulns": vulns},
                          source=src, confidence=60,
                          note="CVE inferidas por versión del software: hay que confirmarlas."))
    for cpe in (data.get("cpes") or [])[:10]:
        out.append(result(M, "ip", ent, f"Tecnología: {cpe}", kind="finding",
                          severity=Sev.LOW, confidence=70))
    names = data.get("hostnames") or []
    if len(names) > 8:
        out.append(result(M, "ip", ent, f"IP compartida: {len(names)} nombres asociados",
                          data={"hostnames": names[:200]},
                          note="Muchos dominios en la misma IP: hosting compartido o CDN."))
        names = []
    for h in names:
        e = Entity.maybe(E.DOMAIN, h)
        if e:
            out.append(result(M, "ip", ent, f"Nombre asociado: {e.value}", kind="entity",
                              entity=e, confidence=70))
    return out
