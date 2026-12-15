from __future__ import annotations

from ...core.models import E, Entity, Result, result
from ...core.registry import module
from ...core.util import is_public_ip

M = "ip.rdap"


@module("rdap", "ip", (E.IP,), "Titular del bloque de red, rango CIDR y contacto de abuso (RDAP)")
async def run(ent: Entity, http, cfg) -> list[Result]:
    if not is_public_ip(ent.value):
        return []
    data = None
    for base in ("https://rdap.org/ip/", "https://rdap.db.ripe.net/ip/",
                 "https://rdap.arin.net/registry/ip/"):
        data = await http.get_json(f"{base}{ent.value}", retries=1)
        if isinstance(data, dict) and data.get("startAddress"):
            break
        data = None
    if not data:
        return [result(M, "ip", ent, "RDAP sin respuesta", kind="error")]
    cidrs = [f"{c.get('v4prefix') or c.get('v6prefix')}/{c.get('length')}"
             for c in data.get("cidr0_cidrs", []) or []]
    emails, orgs = set(), set()

    def walk(ents):
        for e in ents or []:
            for item in (e.get("vcardArray") or [None, []])[1]:
                if isinstance(item, list) and len(item) >= 4:
                    if item[0] == "email":
                        emails.add(str(item[3]).lower())
                    elif item[0] in ("fn", "org") and item[3]:
                        orgs.add(str(item[3]) if not isinstance(item[3], list) else " ".join(item[3]))
            walk(e.get("entities"))

    walk(data.get("entities"))
    info = {"nombre": data.get("name"), "handle": data.get("handle"),
            "rango": f"{data.get('startAddress')} - {data.get('endAddress')}",
            "cidr": cidrs, "pais": data.get("country"), "organizaciones": sorted(orgs)[:10],
            "correos": sorted(emails)[:10]}
    out = [result(M, "ip", ent, f"Red {data.get('name') or '?'} {', '.join(cidrs) or info['rango']}"
                                f" · {', '.join(sorted(orgs)[:2])}",
                  kind="finding", data=info, confidence=90,
                  note="Organización que tiene asignado el bloque de IP y su contacto de abuso.")]
    return out
