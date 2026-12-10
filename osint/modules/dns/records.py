from __future__ import annotations

import asyncio
import uuid

from ...core.models import E, Entity, Result, Sev, result
from ...core.registry import module
from ...core.util import base_domain
from ._resolver import NXDOMAIN, query, txt_value

TYPES = ["A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA"]
DKIM_SELECTORS = ["default", "google", "selector1", "selector2", "k1", "mail", "dkim", "s1", "s2"]
M = "dns.records"


@module("records", "dns", (E.DOMAIN,), "Registros DNS, SPF, DMARC, DKIM, CAA, DNSSEC y comodín")
async def run(ent: Entity, http, cfg) -> list[Result]:
    out: list[Result] = []
    d = ent.value
    seed = ent.depth == 0
    types = TYPES if seed else ["A", "AAAA", "CNAME", "MX", "TXT"]
    answers = dict(zip(types, await asyncio.gather(*(query(d, t) for t in types))))

    # Si el CNAME del propio nombre da NXDOMAIN, el nombre no existe (un CNAME colgante
    # devolvería su registro CNAME y lo trata dns.takeover).
    if answers.get("CNAME") == [NXDOMAIN]:
        return [result(M, "dns", ent, "El dominio no existe (NXDOMAIN)", kind="finding",
                       severity=Sev.LOW if not seed else Sev.MED, confidence=95,
                       note="El nombre no resuelve: puede estar caducado, mal escrito o libre para registrar.")]
    answers = {k: [x for x in v if x != NXDOMAIN] for k, v in answers.items()}

    for rtype, values in answers.items():
        if values:
            out.append(result(M, "dns", ent, f"{rtype}: {', '.join(values)[:110]}",
                              data={rtype: values}, confidence=95))

    for rtype in ("A", "AAAA"):
        for ip in answers.get(rtype, []):
            out.append(result(M, "dns", ent, f"{rtype} -> {ip}", kind="entity",
                              entity=Entity(E.IP, ip), confidence=95))

    for c in answers.get("CNAME", []):
        target = Entity.maybe(E.DOMAIN, c)
        if target:
            out.append(result(M, "dns", ent, f"CNAME -> {target.value}", kind="entity",
                              entity=target, confidence=95))

    for ns in answers.get("NS", []):
        e = Entity.maybe(E.DOMAIN, ns)
        if e:
            out.append(result(M, "dns", ent, f"NS {e.value}", kind="entity", entity=e))

    mx = answers.get("MX", [])
    if mx:
        hosts = sorted({m.split()[-1].rstrip(".").lower() for m in mx})
        out.append(result(M, "dns", ent, f"Proveedor de correo: {', '.join(hosts)[:100]}",
                          kind="finding", data={"mx": mx}, confidence=90))

    # Políticas de correo: solo tiene sentido en el dominio raíz o si recibe correo
    if seed or mx or d == base_domain(d):
        txts = [txt_value(t) for t in answers.get("TXT", [])]
        spf = [t for t in txts if t.lower().startswith("v=spf1")]
        if not spf:
            out.append(result(M, "dns", ent, "SPF ausente", kind="finding",
                              severity=Sev.MED, confidence=90))
        elif len(spf) > 1:
            out.append(result(M, "dns", ent, "SPF duplicado (invalida la política)",
                              kind="finding", severity=Sev.MED, data={"spf": spf},
                              note="Hay más de un registro SPF: los receptores lo tratan como error."))
        elif "+all" in spf[0]:
            out.append(result(M, "dns", ent, "SPF permisivo (+all): autoriza a cualquiera",
                              kind="finding", severity=Sev.HIGH, data={"spf": spf[0]}))
        elif "-all" not in spf[0]:
            out.append(result(M, "dns", ent, "SPF permisivo (sin -all)", kind="finding",
                              severity=Sev.LOW, data={"spf": spf[0]}))
        else:
            out.append(result(M, "dns", ent, "SPF estricto (-all)", data={"spf": spf[0]}))

        for t in txts:
            low = t.lower()
            for marker in ("google-site-verification", "ms=", "facebook-domain-verification",
                           "apple-domain-verification", "atlassian-domain-verification",
                           "docusign", "stripe-verification", "zoom", "openai-domain-verification",
                           "globalsign", "adobe-idp-site-verification", "hubspot"):
                if low.startswith(marker) or marker in low.split("=")[0]:
                    out.append(result(M, "dns", ent, f"Servicio verificado por TXT: {marker.rstrip('=')}",
                                      kind="finding", data={"txt": t[:200]}, confidence=80,
                                      note="Los TXT de verificación revelan qué servicios SaaS usa la organización."))
                    break

        dmarc = [txt_value(t) for t in await query(f"_dmarc.{d}", "TXT") if t != NXDOMAIN]
        dmarc = [t for t in dmarc if t.lower().startswith("v=dmarc1")]
        if not dmarc:
            out.append(result(M, "dns", ent, "DMARC ausente", kind="finding",
                              severity=Sev.MED, confidence=90))
        else:
            pol = dmarc[0].lower().replace(" ", "")
            if ";p=none" in ";" + pol:
                out.append(result(M, "dns", ent, "DMARC en p=none (solo monitoriza)",
                                  kind="finding", severity=Sev.LOW, data={"dmarc": dmarc[0]}))
            else:
                out.append(result(M, "dns", ent, "DMARC aplicado", data={"dmarc": dmarc[0]}))
            for part in dmarc[0].split(";"):
                if part.strip().lower().startswith(("rua=", "ruf=")):
                    for addr in part.split("=", 1)[1].split(","):
                        em = Entity.maybe(E.EMAIL, addr.strip().removeprefix("mailto:").split("!")[0])
                        if em:
                            out.append(result(M, "dns", ent, f"Correo de informes DMARC: {em.value}",
                                              kind="entity", entity=em, confidence=80))

    if seed:
        dkim = await asyncio.gather(*(query(f"{s}._domainkey.{d}", "TXT", 4.0)
                                      for s in DKIM_SELECTORS))
        found = [s for s, v in zip(DKIM_SELECTORS, dkim) if v and v != [NXDOMAIN]]
        if found:
            out.append(result(M, "dns", ent, f"DKIM publicado (selectores: {', '.join(found)})",
                              data={"selectors": found}, confidence=85))

        if not answers.get("CAA") and d == base_domain(d):
            out.append(result(M, "dns", ent, "Sin registro CAA", kind="finding", severity=Sev.INFO,
                              note="Sin CAA cualquier autoridad puede emitir certificados para el dominio."))

        dnskey = await query(d, "DNSKEY")
        if d == base_domain(d):
            if dnskey and dnskey != [NXDOMAIN]:
                out.append(result(M, "dns", ent, "DNSSEC activado", confidence=90))
            else:
                out.append(result(M, "dns", ent, "DNSSEC no activado", kind="finding",
                                  severity=Sev.LOW, confidence=80))

        wild = await query(f"{uuid.uuid4().hex[:12]}.{d}", "A")
        if wild and wild != [NXDOMAIN]:
            out.append(result(M, "dns", ent, "DNS comodín (*.dominio resuelve)", kind="finding",
                              severity=Sev.LOW, data={"A": wild}, confidence=90))
    return out
