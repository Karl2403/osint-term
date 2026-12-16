from __future__ import annotations

from ...core.models import E, Entity, Result, Sev, result
from ...core.registry import module
from ...core.util import DISPOSABLE, FREE_PROVIDERS, is_role_account
from ..dns._resolver import NXDOMAIN, query

M = "email.validate"


@module("validate", "email", (E.EMAIL,), "Formato, MX, proveedor gratuito/desechable y pivotes")
async def run(ent: Entity, http, cfg) -> list[Result]:
    local, domain = ent.value.rsplit("@", 1)
    mx = [m for m in await query(domain, "MX") if m != NXDOMAIN]
    out: list[Result] = []
    kind = ("desechable" if domain in DISPOSABLE else
            "gratuito" if domain in FREE_PROVIDERS else "corporativo/propio")
    out.append(result(M, "email", ent,
                      f"Dominio {domain}: {'acepta correo' if mx else 'SIN servidor de correo (MX)'}"
                      f" · proveedor {kind}",
                      kind="finding", severity=Sev.INFO if mx else Sev.MED,
                      data={"mx": mx, "tipo": kind, "rol": is_role_account(local)}, confidence=95,
                      note="" if mx else "Sin MX el buzón no puede recibir correo: probablemente no existe."))
    if domain in DISPOSABLE:
        out.append(result(M, "email", ent, "Correo desechable/temporal", kind="finding",
                          severity=Sev.MED, confidence=90))
    if is_role_account(local):
        out.append(result(M, "email", ent, f"Buzón genérico de rol ({local}@)",
                          note="Dirección de departamento, no de una persona concreta."))

    if domain not in FREE_PROVIDERS and domain not in DISPOSABLE:
        d = Entity.maybe(E.DOMAIN, domain)
        if d:
            out.append(result(M, "email", ent, f"Dominio del correo: {d.value}", kind="entity",
                              entity=d, confidence=95))
    # el alias del correo suele reutilizarse como nombre de usuario
    alias = local.split("+", 1)[0]
    if ent.depth == 0 and not is_role_account(local) and len(alias) >= 4 and alias.replace(
            ".", "").replace("_", "").replace("-", "").isalnum():
        u = Entity.maybe(E.USERNAME, alias)
        if u:
            out.append(result(M, "email", ent, f"Posible alias reutilizado: {u.value}",
                              kind="entity", entity=u, confidence=65,
                              source=f"finding:{out[0].id}", source_kind="derived",
                              note="Alias inferido del local-part del correo, no observado en ninguna fuente."))
    return out
