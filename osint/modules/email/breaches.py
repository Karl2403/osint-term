from __future__ import annotations

from urllib.parse import quote

from ...core.models import E, Entity, Result, Sev, result
from ...core.registry import module

M = "email.breaches"


@module("breaches", "email", (E.EMAIL,), "Brechas conocidas (Have I Been Pwned)",
        requires_keys=("hibp",))
async def run(ent: Entity, http, cfg) -> list[Result]:
    hdrs = {"hibp-api-key": cfg["keys"]["hibp"], "User-Agent": "osint-term"}
    status, data = await http.json_status(
        "GET", f"https://haveibeenpwned.com/api/v3/breachedaccount/{quote(ent.value)}"
        "?truncateResponse=false", headers=hdrs)
    if status == 404:
        return [result(M, "email", ent, "HIBP: sin brechas conocidas", confidence=95)]
    if status in (401, 403):
        return [result(M, "email", ent, f"clave de HIBP rechazada (HTTP {status})", kind="error")]
    if status != 200 or not isinstance(data, list):
        return [result(M, "email", ent, f"HIBP no disponible (HTTP {status})", kind="error")]
    out = [result(M, "email", ent, f"HIBP: aparece en {len(data)} brechas", kind="finding",
                  severity=Sev.HIGH, data={"breaches": [b.get("Name") for b in data]},
                  source=f"https://haveibeenpwned.com/account/{quote(ent.value)}", confidence=95)]
    for b in data[:40]:
        classes = b.get("DataClasses") or []
        sev = Sev.HIGH if "Passwords" in classes else Sev.MED
        out.append(result(M, "email", ent, f"Brecha: {b.get('Title')} ({b.get('BreachDate')})",
                          kind="finding", severity=sev, data={"datos": classes,
                                                              "dominio": b.get("Domain")},
                          confidence=95))
    return out
