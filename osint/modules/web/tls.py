from __future__ import annotations

import asyncio
import socket
import ssl
from datetime import UTC, datetime

from ...core.models import E, Entity, Result, Sev, result
from ...core.registry import module
from ...core.util import base_domain

M = "web.tls"


def _grab(host: str, port: int = 443) -> dict:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with (
        socket.create_connection((host, port), timeout=8) as sock,
        ctx.wrap_socket(sock, server_hostname=host) as s,
    ):
        der = s.getpeercert(binary_form=True)
        version = s.version()
    if der is None:
        raise ssl.SSLError("el servidor no presentó certificado")
    # Decodificar con verificación desactivada: usamos el decodificador interno de ssl
    import os
    import tempfile
    pem = ssl.DER_cert_to_PEM_cert(der)
    with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as fh:
        fh.write(pem)
        path = fh.name
    try:
        info = ssl._ssl._test_decode_cert(path)  # type: ignore[attr-defined]
    finally:
        os.unlink(path)
    info["tls_version"] = version
    # ¿Es válido para un cliente normal?
    try:
        vctx = ssl.create_default_context()
        with (
            socket.create_connection((host, port), timeout=8) as sock,
            vctx.wrap_socket(sock, server_hostname=host),
        ):
            info["valid"] = True
    except ssl.SSLCertVerificationError as exc:
        info["valid"] = False
        info["verify_error"] = exc.verify_message
    except OSError:
        info["valid"] = None
    return info


def _name(rdn) -> dict:
    return {k: v for part in rdn or () for (k, v) in part}


@module("tls", "web", (E.DOMAIN,), "Certificado TLS: emisor, caducidad, SAN y versión")
async def run(ent: Entity, http, cfg) -> list[Result]:
    if cfg.get("tor") or cfg.get("proxy"):
        return []   # conexión directa: no se usa con proxy/Tor para no filtrar la IP
    try:
        info = await asyncio.wait_for(asyncio.to_thread(_grab, ent.value), 25)
    except (TimeoutError, OSError, ssl.SSLError, ValueError):
        return []
    subject, issuer = _name(info.get("subject")), _name(info.get("issuer"))
    sans = [v for k, v in info.get("subjectAltName", ()) if k == "DNS"]
    not_after = datetime.strptime(info["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=UTC)
    days = (not_after - datetime.now(UTC)).days
    out = [result(M, "web", ent, f"Certificado de {issuer.get('organizationName') or issuer.get('commonName')}"
                                 f" · CN={subject.get('commonName')} · caduca en {days} días · {info.get('tls_version')}",
                  kind="finding", confidence=95,
                  data={"subject": subject, "issuer": issuer, "san": sans[:200],
                        "notBefore": info.get("notBefore"), "notAfter": info.get("notAfter"),
                        "serial": info.get("serialNumber"), "valido": info.get("valid"),
                        "error": info.get("verify_error")},
                  note="El certificado revela la organización, la CA y otros nombres del mismo servidor.")]
    if days < 0:
        out.append(result(M, "web", ent, f"Certificado caducado hace {-days} días", kind="finding",
                          severity=Sev.HIGH, confidence=95))
    elif days < 15:
        out.append(result(M, "web", ent, f"Certificado caduca en {days} días", kind="finding",
                          severity=Sev.MED, confidence=95))
    if info.get("valid") is False and days >= 0:
        out.append(result(M, "web", ent, f"Certificado no válido: {info.get('verify_error')}",
                          kind="finding", severity=Sev.MED, confidence=90,
                          note="Los navegadores mostrarán un aviso de seguridad (autofirmado, "
                               "nombre incorrecto o cadena incompleta)."))
    if info.get("tls_version") in ("TLSv1", "TLSv1.1", "SSLv3"):
        out.append(result(M, "web", ent, f"TLS antiguo negociado: {info['tls_version']}",
                          kind="finding", severity=Sev.MED, confidence=90))
    if subject.get("organizationName"):
        out.append(result(M, "web", ent, f"Organización en el certificado: {subject['organizationName']}",
                          kind="finding", severity=Sev.LOW, confidence=90))
    root = base_domain(ent.value)
    for san in sorted(set(sans))[:60]:
        e = Entity.maybe(E.DOMAIN, san)
        if e and e.value != ent.value and base_domain(e.value) == root:
            out.append(result(M, "web", ent, f"Nombre en el certificado: {e.value}", kind="entity",
                              entity=e, confidence=90))
    return out
