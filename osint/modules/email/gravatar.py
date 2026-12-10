from __future__ import annotations

import hashlib

from ...core.models import E, Entity, Result, Sev, result
from ...core.registry import module

M = "email.gravatar"


@module("gravatar", "email", (E.EMAIL,), "Perfil público de Gravatar asociado al correo")
async def run(ent: Entity, http, cfg) -> list[Result]:
    h = hashlib.md5(ent.value.strip().lower().encode()).hexdigest()
    status, data = await http.json_status("GET", f"https://en.gravatar.com/{h}.json")
    if status != 200 or not isinstance(data, dict) or not data.get("entry"):
        # ¿tiene al menos avatar?
        st, _, _ = await http.get(f"https://www.gravatar.com/avatar/{h}?d=404", quiet=True)
        if st == 200:
            return [result(M, "email", ent, "Gravatar: tiene foto de perfil pública", kind="finding",
                           severity=Sev.LOW, source=f"https://www.gravatar.com/avatar/{h}?s=400")]
        return [result(M, "email", ent, "Gravatar: sin perfil")]
    p = data["entry"][0]
    out = [result(M, "email", ent,
                  f"Gravatar: {p.get('displayName') or p.get('preferredUsername')} "
                  f"{('· ' + p['currentLocation']) if p.get('currentLocation') else ''}",
                  kind="finding", severity=Sev.MED, confidence=95,
                  source=p.get("profileUrl"),
                  data={"nombre": (p.get("name") or {}).get("formatted"),
                        "usuario": p.get("preferredUsername"), "sobre_mi": p.get("aboutMe"),
                        "ubicacion": p.get("currentLocation"),
                        "foto": p.get("thumbnailUrl"),
                        "cuentas": [a.get("url") for a in p.get("accounts", []) or []],
                        "webs": [u.get("value") for u in p.get("urls", []) or []]})]
    if p.get("preferredUsername"):
        u = Entity.maybe(E.USERNAME, p["preferredUsername"])
        if u:
            out.append(result(M, "email", ent, f"Usuario Gravatar: {u.value}", kind="entity",
                              entity=u, confidence=80))
    for acc in p.get("accounts", []) or []:
        if acc.get("username"):
            u = Entity.maybe(E.USERNAME, acc["username"])
            if u:
                out.append(result(M, "email", ent,
                                  f"Cuenta enlazada en {acc.get('shortname') or acc.get('domain')}: "
                                  f"{u.value}", kind="entity", entity=u, confidence=85))
    return out
