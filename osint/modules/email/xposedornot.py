from __future__ import annotations

from urllib.parse import quote

from ...core.models import E, Entity, Result, Sev, result
from ...core.registry import module

M = "email.xposedornot"


@module("xposedornot", "email", (E.EMAIL,), "Brechas públicas sin clave (XposedOrNot)")
async def run(ent: Entity, http, cfg) -> list[Result]:
    status, data = await http.json_status(
        "GET", f"https://api.xposedornot.com/v1/check-email/{quote(ent.value)}",
        retries=4, backoff=(4.0, 8.0, 15.0, 20.0))
    if status == 404 or (isinstance(data, dict) and data.get("Error")):
        return [result(M, "email", ent, "XposedOrNot: sin brechas conocidas", confidence=85)]
    if status != 200 or not isinstance(data, dict):
        return [result(M, "email", ent, f"XposedOrNot no disponible (HTTP {status})", kind="error")]
    names: list[str] = []
    for group in data.get("breaches") or []:
        names.extend(group if isinstance(group, list) else [group])
    if not names:
        return [result(M, "email", ent, "XposedOrNot: sin brechas conocidas", confidence=85)]
    out = [result(M, "email", ent, f"Brecha: aparece en {len(names)} filtraciones públicas",
                  kind="finding", severity=Sev.HIGH, confidence=85,
                  data={"brechas": names},
                  source=f"https://xposedornot.com/xposed#{quote(ent.value)}")]
    analytics = await http.get_json(
        f"https://api.xposedornot.com/v1/breach-analytics?email={quote(ent.value)}")
    if isinstance(analytics, dict):
        summary = (analytics.get("BreachMetrics") or {})
        pw = (summary.get("passwords_strength") or [{}])
        details = (analytics.get("ExposedBreaches") or {}).get("breaches_details") or []
        for b in details[:30]:
            out.append(result(M, "email", ent,
                              f"Brecha: {b.get('breach')} ({b.get('xposed_date')})",
                              kind="finding", severity=Sev.MED, confidence=85,
                              data={"datos": b.get("xposed_data"), "dominio": b.get("domain"),
                                    "contraseña": b.get("password_risk")}))
        if pw and pw[0]:
            out.append(result(M, "email", ent, "Calidad de contraseñas filtradas",
                              data={"passwords": pw[0]}))
    return out
