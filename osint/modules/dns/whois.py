from __future__ import annotations

from datetime import datetime, timezone

from ...core.models import E, Entity, Result, Sev, result
from ...core.registry import module
from ...core.util import ROLE_ACCOUNTS, base_domain

M = "dns.whois"


def _vcard(entity: dict) -> dict:
    out: dict = {}
    for item in (entity.get("vcardArray") or [None, []])[1]:
        if not isinstance(item, list) or len(item) < 4:
            continue
        key, val = item[0], item[3]
        if key in ("fn", "org", "email", "tel", "adr"):
            if isinstance(val, list):
                val = ", ".join(str(x) for x in val if x)
            out[key] = str(val).strip()
    return out


def _date(s: str | None) -> datetime | None:
    if not s:
        return None
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None


@module("whois", "dns", (E.DOMAIN,), "WHOIS/RDAP: registrador, fechas, titular y estado")
async def run(ent: Entity, http, cfg) -> list[Result]:
    if ent.value != base_domain(ent.value):
        return []   # solo el dominio registrable
    data = await http.get_json(f"https://rdap.org/domain/{ent.value}")
    if not data:
        return [result(M, "dns", ent,
                       "RDAP sin datos (el TLD puede no publicar RDAP, p. ej. .es)",
                       source=f"https://who.is/whois/{ent.value}",
                       note="Consulta el WHOIS manualmente en el enlace.")]
    events = {e.get("eventAction"): e.get("eventDate") for e in data.get("events", [])}
    created = _date(events.get("registration"))
    expires = _date(events.get("expiration"))
    changed = _date(events.get("last changed"))
    contacts: dict[str, dict] = {}
    registrar = ""
    for e in data.get("entities", []) or []:
        roles = e.get("roles") or []
        card = _vcard(e)
        if "registrar" in roles:
            registrar = card.get("fn") or card.get("org") or ""
        if "registrar" in roles:
            continue   # los contactos del registrador (abuse@registrador) no son del titular
        for role in roles:
            if card and role not in ("abuse", "reseller", "sponsor"):
                contacts[role] = card

    info = {
        "registrador": registrar,
        "creado": created.date().isoformat() if created else None,
        "caduca": expires.date().isoformat() if expires else None,
        "modificado": changed.date().isoformat() if changed else None,
        "estado": data.get("status"),
        "nameservers": [n.get("ldhName", "").lower() for n in data.get("nameservers", []) or []],
        "contactos": contacts,
    }
    out = [result(M, "dns", ent, f"Registrador: {registrar or '?'} · creado {info['creado']} · "
                                 f"caduca {info['caduca']}",
                  kind="finding", data=info, confidence=95,
                  source=f"https://lookup.icann.org/en/lookup?name={ent.value}")]

    now = datetime.now(timezone.utc)
    if created:
        age = (now - created).days
        if age < 180:
            out.append(result(M, "dns", ent, f"Dominio reciente: registrado hace {age} días",
                              kind="finding", severity=Sev.MED if age < 60 else Sev.LOW,
                              data={"creado": info["creado"]}, confidence=95))
    if expires:
        left = (expires - now).days
        if left < 30:
            out.append(result(M, "dns", ent, f"Caduca el dominio en {left} días",
                              kind="finding", severity=Sev.MED, data={"caduca": info["caduca"]},
                              confidence=95))

    for role, card in contacts.items():
        if card.get("email"):
            em = Entity.maybe(E.EMAIL, card["email"])
            if (em and not any(w in em.value for w in ("redacted", "privacy", "proxy", "whois", "abuse"))
                    and em.value.split("@")[0] not in ROLE_ACCOUNTS - {"admin", "info", "contact", "contacto"}):
                out.append(result(M, "dns", ent, f"Correo WHOIS ({role}): {em.value}",
                                  kind="entity", entity=em, confidence=85))
        name = card.get("org") or card.get("fn")
        if name and not any(w in name.lower() for w in ("redacted", "privacy", "proxy", "withheld")):
            out.append(result(M, "dns", ent, f"Titular WHOIS ({role}): {name}",
                              kind="finding", severity=Sev.LOW, data=card, confidence=80,
                              note="Persona u organización que figura como contacto del dominio."))
    return out
