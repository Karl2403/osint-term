from __future__ import annotations

import asyncio
import smtplib
import uuid

from ...core.models import E, Entity, Result, Sev, result
from ...core.registry import module
from ..dns._resolver import NXDOMAIN, query

M = "email.smtp"


def _rcpt(mx: str, emails: list[str]) -> list[int | str]:
    codes: list[int | str] = []
    s = smtplib.SMTP(timeout=12)
    try:
        s.connect(mx, 25)
        s.ehlo_or_helo_if_needed()
        s.mail("verify@example.org")
        for e in emails:
            code, _ = s.rcpt(e)
            codes.append(code)
    finally:
        try:
            s.quit()
        except Exception:  # noqa: BLE001
            pass
    return codes


@module("smtp", "email", (E.EMAIL,), "Verificación SMTP del buzón (RCPT TO) y catch-all",
        passive=False, max_depth=1)
async def run(ent: Entity, http, cfg) -> list[Result]:
    domain = ent.value.rsplit("@", 1)[-1]
    mx = [m for m in await query(domain, "MX") if m != NXDOMAIN]
    if not mx:
        return [result(M, "email", ent, "sin MX: no se puede verificar", kind="error")]
    host = sorted(mx, key=lambda m: int(m.split()[0]) if m.split()[0].isdigit() else 99)[0]
    host = host.split()[-1].rstrip(".")
    fake = f"{uuid.uuid4().hex[:14]}@{domain}"
    try:
        real, bogus = await asyncio.to_thread(_rcpt, host, [ent.value, fake])
    except Exception as exc:  # noqa: BLE001
        return [result(M, "email", ent,
                       f"SMTP no verificable en {host}: {type(exc).__name__} "
                       "(muchos ISP bloquean el puerto 25 saliente)", kind="error")]
    if real in (250, 251) and bogus in (250, 251):
        return [result(M, "email", ent, "SMTP: el dominio acepta cualquier buzón (catch-all)",
                       kind="finding", severity=Sev.LOW, data={"mx": host}, confidence=70,
                       note="Con catch-all no se puede confirmar si el buzón concreto existe.")]
    if real in (250, 251):
        return [result(M, "email", ent, "SMTP: el buzón existe", kind="finding", severity=Sev.MED,
                       data={"mx": host, "codigo": real}, confidence=85)]
    return [result(M, "email", ent, f"SMTP: buzón rechazado (código {real})", kind="finding",
                   severity=Sev.LOW, data={"mx": host, "codigo": real}, confidence=70)]
