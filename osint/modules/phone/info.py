from __future__ import annotations

from urllib.parse import quote_plus

import phonenumbers
from phonenumbers import PhoneNumberType, carrier, geocoder, timezone

from ...core.models import E, Entity, Result, Sev, result
from ...core.registry import module

M = "phone.info"
TYPES = {
    PhoneNumberType.FIXED_LINE: "fijo", PhoneNumberType.MOBILE: "móvil",
    PhoneNumberType.FIXED_LINE_OR_MOBILE: "fijo o móvil", PhoneNumberType.TOLL_FREE: "gratuito",
    PhoneNumberType.PREMIUM_RATE: "tarificación especial", PhoneNumberType.SHARED_COST: "coste compartido",
    PhoneNumberType.VOIP: "VoIP", PhoneNumberType.PERSONAL_NUMBER: "número personal",
    PhoneNumberType.PAGER: "buscapersonas", PhoneNumberType.UAN: "número corporativo",
    PhoneNumberType.VOICEMAIL: "buzón de voz", PhoneNumberType.UNKNOWN: "desconocido",
}


@module("info", "phone", (E.PHONE,), "País, operadora original, tipo de línea, zona horaria y enlaces")
async def run(ent: Entity, http, cfg) -> list[Result]:
    region = None if ent.value.startswith("+") else str(cfg.get("phone_region", "ES"))
    try:
        num = phonenumbers.parse(ent.value, region)
    except phonenumbers.NumberParseException as exc:
        return [result(M, "phone", ent, f"número no válido: {exc}", kind="error")]
    valid = phonenumbers.is_valid_number(num)
    e164 = phonenumbers.format_number(num, phonenumbers.PhoneNumberFormat.E164)
    internacional = phonenumbers.format_number(num, phonenumbers.PhoneNumberFormat.INTERNATIONAL)
    nacional = phonenumbers.format_number(num, phonenumbers.PhoneNumberFormat.NATIONAL)
    pais: str | None = geocoder.country_name_for_number(num, "es")
    zona: str | None = geocoder.description_for_number(num, "es")
    region_code: str | None = phonenumbers.region_code_for_number(num)
    operadora: str | None = carrier.name_for_number(num, "es")
    tipo = TYPES.get(phonenumbers.number_type(num), "desconocido")
    data = {
        "valido": valid,
        "posible": phonenumbers.is_possible_number(num),
        "e164": e164,
        "internacional": internacional,
        "nacional": nacional,
        "pais": pais,
        "zona": zona,
        "region": region_code,
        "operadora_original": operadora,
        "tipo": tipo,
        "zonas_horarias": list(timezone.time_zones_for_number(num)),
    }
    out = [result(M, "phone", ent,
                  f"{internacional} · {pais or '?'} {('· ' + zona) if zona and zona != pais else ''}"
                  f"· {tipo} · {operadora or 'operadora ?'}"
                  + ("" if valid else " · NO VÁLIDO"),
                  kind="finding", severity=Sev.LOW if valid else Sev.MED, data=data, confidence=90,
                  note="La operadora es la original del rango: el número pudo portarse a otra.")]
    digits = e164.lstrip("+")
    links = {
        "WhatsApp": f"https://wa.me/{digits}",
        "Telegram": f"https://t.me/+{digits}",
        "Google": f"https://www.google.com/search?q={quote_plus(chr(34) + nacional + chr(34) + ' OR ' + chr(34) + e164 + chr(34))}",
        "Listas de spam (ListaSpam)": f"https://www.listaspam.com/busca.php?Telefono={digits[-9:]}",
        "Tellows": f"https://www.tellows.es/num/{digits[-9:]}",
        "Truecaller": f"https://www.truecaller.com/search/{(region_code or 'es').lower()}/{digits[len(str(num.country_code)):]}",
        "Sync.me": f"https://sync.me/search/?number={digits}",
        "Signal": f"https://signal.me/#p/{e164}",
        "Búsqueda en redes (Google)": "https://www.google.com/search?q=" + quote_plus(
            f'"{internacional}" OR "{nacional}" site:facebook.com OR site:linkedin.com OR site:instagram.com'),
    }
    for name, url in links.items():
        out.append(result(M, "phone", ent, f"Comprobar en {name}", source=url, confidence=50))
    return out
