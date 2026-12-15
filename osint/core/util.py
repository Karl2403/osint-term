"""Utilidades compartidas por los módulos."""
from __future__ import annotations

import hashlib
import ipaddress
import json
from pathlib import Path
from typing import Any

DATA = Path(__file__).resolve().parents[1] / "data"

# Sufijos de segundo nivel habituales (aproximación ligera a la Public Suffix List).
_SECOND_LEVEL = {"co", "com", "org", "net", "gob", "gov", "edu", "ac", "nom", "ltd", "plc",
                 "mil", "int", "info", "biz", "or", "ne", "go", "lg", "sch", "res", "web"}

FREE_PROVIDERS = {
    "gmail.com", "googlemail.com", "hotmail.com", "hotmail.es", "outlook.com", "outlook.es",
    "live.com", "msn.com", "yahoo.com", "yahoo.es", "ymail.com", "icloud.com", "me.com",
    "mac.com", "aol.com", "gmx.com", "gmx.es", "gmx.de", "proton.me", "protonmail.com",
    "pm.me", "tutanota.com", "tuta.io", "zoho.com", "yandex.com", "yandex.ru", "mail.ru",
    "qq.com", "163.com", "telefonica.net", "movistar.es", "terra.es",
}

DISPOSABLE = {
    "mailinator.com", "10minutemail.com", "guerrillamail.com", "temp-mail.org", "yopmail.com",
    "trashmail.com", "sharklasers.com", "getnada.com", "dispostable.com", "maildrop.cc",
    "throwawaymail.com", "fakeinbox.com", "tempmail.dev", "mohmal.com", "emailondeck.com",
}

ROLE_ACCOUNTS = {"admin", "info", "contact", "contacto", "support", "soporte", "sales",
                 "ventas", "hello", "hola", "office", "webmaster", "postmaster", "abuse",
                 "noreply", "no-reply", "security", "privacy", "billing", "hr", "rrhh",
                 "marketing", "press", "prensa", "jobs", "empleo", "hostmaster", "root",
                 "ayuda", "help", "mail", "correo", "web", "legal", "team", "equipo", "service",
                 "servicio", "atencion", "comercial", "reservas", "booking", "careers",
                 "recruitment", "newsletter", "facturacion", "contabilidad", "administracion",
                 "donotreply", "mailer-daemon", "notifications", "notificaciones"}


def is_role_account(local: str) -> bool:
    """Buzón genérico de rol (info@, soporte@…). Ignora ``+etiqueta`` y mayúsculas; ``no_reply`` y
    ``no-reply`` cuentan igual."""
    base = local.lower().split("+", 1)[0].replace("_", "-")
    return base in ROLE_ACCOUNTS or base.replace("-", "") in ROLE_ACCOUNTS


def base_domain(name: str) -> str:
    """Dominio registrable aproximado: 'a.b.ejemplo.co.uk' -> 'ejemplo.co.uk'."""
    parts = name.lower().strip(".").removeprefix("www.").split(".")
    if len(parts) <= 2:
        return ".".join(parts)
    if len(parts[-1]) == 2 and parts[-2] in _SECOND_LEVEL:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def in_scope(name: str, roots: set[str]) -> bool:
    name = name.lower().strip(".").removeprefix("www.")
    return any(name == r or name.endswith("." + r) for r in (x.removeprefix("www.") for x in roots))


def is_public_ip(value: str) -> bool:
    try:
        return ipaddress.ip_address(value).is_global
    except ValueError:
        return False


def file_hashes(path: Path) -> dict[str, str]:
    md5, sha1, sha256 = hashlib.md5(), hashlib.sha1(), hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
    return {"md5": md5.hexdigest(), "sha1": sha1.hexdigest(), "sha256": sha256.hexdigest()}


def load_json(name: str, default: Any) -> Any:
    try:
        return json.loads((DATA / name).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def parse_json(text: str) -> Any:
    try:
        return json.loads(text)
    except (ValueError, TypeError):
        return None


def short(value: Any, n: int = 120) -> str:
    s = str(value)
    return s if len(s) <= n else s[: n - 1] + "…"
