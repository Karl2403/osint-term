from __future__ import annotations

from ...core.models import E, Entity, Result, result
from ...core.registry import module
from ...core.util import is_public_ip

M = "ip.geo"


@module("geo", "ip", (E.IP,), "Geolocalización, proveedor, ASN y rDNS (ip-api / ipwho.is)")
async def run(ent: Entity, http, cfg) -> list[Result]:
    if not is_public_ip(ent.value):
        return [result(M, "ip", ent, "IP privada/reservada: sin geolocalización pública")]
    data = await http.get_json(
        f"http://ip-api.com/json/{ent.value}?fields=status,message,country,countryCode,"
        "regionName,city,zip,lat,lon,timezone,isp,org,as,asname,reverse,mobile,proxy,hosting")
    if not data or data.get("status") != "success":
        alt = await http.get_json(f"https://ipwho.is/{ent.value}")
        if not alt or not alt.get("success"):
            return [result(M, "ip", ent, "sin datos de geolocalización", kind="error")]
        conn = alt.get("connection") or {}
        data = {"country": alt.get("country"), "countryCode": alt.get("country_code"),
                "regionName": alt.get("region"), "city": alt.get("city"),
                "lat": alt.get("latitude"), "lon": alt.get("longitude"),
                "isp": conn.get("isp"), "org": conn.get("org"),
                "as": f"AS{conn.get('asn')} {conn.get('org', '')}" if conn.get("asn") else "",
                "timezone": (alt.get("timezone") or {}).get("id")}
    where = ", ".join(x for x in (data.get("city"), data.get("regionName"), data.get("country")) if x)
    flags = [k for k in ("hosting", "proxy", "mobile") if data.get(k)]
    out = [result(M, "ip", ent, f"{where or '?'} · {data.get('isp') or data.get('org') or '?'}"
                                + (f" · {'/'.join(flags)}" if flags else ""),
                  kind="finding", data=data, confidence=80,
                  source=f"https://www.google.com/maps?q={data.get('lat')},{data.get('lon')}"
                  if data.get("lat") is not None else None,
                  note="Ubicación aproximada del proveedor (no de una persona). "
                       "'hosting' indica servidor en centro de datos; 'proxy' VPN/proxy/Tor.")]
    asn = (data.get("as") or "").split()
    if asn:
        e = Entity.maybe(E.ASN, asn[0])
        if e:
            out.append(result(M, "ip", ent, f"ASN {e.value} ({data.get('asname') or data.get('org') or ''})",
                              kind="entity", entity=e, confidence=90))
    if data.get("reverse"):
        e = Entity.maybe(E.DOMAIN, data["reverse"])
        if e:
            out.append(result(M, "ip", ent, f"rDNS {e.value}", kind="entity", entity=e))
    return out
