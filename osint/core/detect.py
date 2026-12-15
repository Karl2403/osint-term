"""Clasificador de objetivo: ``detect(valor)`` → ``Detection(entity, confianza, motivo)``.

Orden de decisión (la primera regla que encaja gana). ``--type`` gana siempre; después, un
archivo que existe en disco. Confianza y motivo son obligatorios en todo retorno, también en error
(``entity=None``, confianza 0).
"""
from __future__ import annotations

import hashlib
import ipaddress
import re
from dataclasses import dataclass
from pathlib import Path

import phonenumbers

from .models import E, Entity

IMAGE_EXT = {".jpg", ".jpeg", ".png", ".webp", ".tif", ".tiff", ".heic", ".gif", ".bmp"}
DOC_EXT = {".pdf", ".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".docm", ".xlsm"}
# Se pueden forzar con --type. CERT queda fuera hasta la fase 7 (ver docs/decisiones/0005).
TYPE_NAMES = {t.value: t for t in E if t is not E.CERT}
CONFIRMAR_BAJO = 60

_SCHEME = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")
_HEX = re.compile(r"^(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})$")
_EVM = re.compile(r"^0x[a-fA-F0-9]{40}$")
_ASN = re.compile(r"^(?i:as)\d{1,10}$")
_ASN_MAL = re.compile(r"^AS[a-z]+$")
_V4_PORT = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})$")
_V6_PORT = re.compile(r"^\[([0-9a-fA-F:.]+)\]:(\d{1,5})$")
_HOST_PORT = re.compile(r"^([^\s/:@]+):(\d{1,5})$")
_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_TOKEN = re.compile(r"^[\w.'’-]+$", re.UNICODE)
_WORD = re.compile(r"^[^\W\d_][\w'’.-]*$", re.UNICODE)
_USER = re.compile(r"^[\w-]+$", re.UNICODE)


@dataclass(frozen=True, slots=True)
class Detection:
    entity: Entity | None
    confianza: int
    motivo: str

    @property
    def ok(self) -> bool:
        return self.entity is not None

    @property
    def necesita_confirmacion(self) -> bool:
        return self.entity is not None and self.confianza < CONFIRMAR_BAJO


def clean_input(value: str) -> str:
    v = value.strip()
    # rutas arrastradas a la terminal: 'ruta con espacios' o "ruta"
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
        v = v[1:-1]
    return v.replace("\\ ", " ").strip()


def _err(motivo: str) -> Detection:
    return Detection(None, 0, motivo)


def _bech32_ok(addr: str) -> bool:
    if addr != addr.lower() and addr != addr.upper():
        return False
    a = addr.lower()
    pos = a.rfind("1")
    hrp, tail = a[:pos], a[pos + 1:]
    if pos < 1 or hrp != "bc" or len(tail) < 6 or any(c not in _B32 for c in tail):
        return False
    vals = [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp] + [_B32.index(c) for c in tail]
    chk = 1
    for v in vals:
        top = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i, g in enumerate((0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)):
            if (top >> i) & 1:
                chk ^= g
    return chk in (1, 0x2BC830A3)           # bech32 / bech32m


def _base58check_ok(addr: str) -> bool:
    if not addr or addr[0] not in "13" or any(c not in _B58 for c in addr):
        return False
    n = 0
    for c in addr:
        n = n * 58 + _B58.index(c)
    raw = n.to_bytes(25, "big") if n.bit_length() <= 200 else b""
    return len(raw) == 25 and hashlib.sha256(hashlib.sha256(raw[:-4]).digest()).digest()[:4] == raw[-4:]


def _port(txt: str) -> int | None:
    p = int(txt)
    return p if 1 <= p <= 65535 else None


def _split_ip_port(v: str) -> tuple[str, int | None]:
    for rx in (_V4_PORT, _V6_PORT):
        m = rx.match(v)
        if m and (p := _port(m.group(2))):
            return m.group(1), p
    return v, None


def _file_kind(p: Path) -> E | None:
    """Tipo de un archivo existente: por extensión y, si no basta, por los primeros bytes."""
    ext = p.suffix.lower()
    if ext in IMAGE_EXT:
        return E.IMAGE
    if ext in DOC_EXT:
        return E.DOC
    try:
        with p.open("rb") as fh:
            head = fh.read(16)
    except OSError:
        return None
    if head.startswith((b"\xff\xd8\xff", b"\x89PNG\r\n\x1a\n", b"GIF8", b"BM")) or (
            head[:4] == b"RIFF" and head[8:12] == b"WEBP"):
        return E.IMAGE
    return E.DOC if head.startswith(b"%PDF") else None


def _forced(v: str, forced: str) -> Detection:
    if forced not in TYPE_NAMES:
        return _err(f"tipo desconocido: {forced}")
    t, meta = TYPE_NAMES[forced], {}
    if t in (E.IMAGE, E.DOC):
        p = Path(v).expanduser()
        if not p.is_file():
            return _err(f"el archivo no existe: {v}")
        v = str(p.resolve())
    if t in (E.IP, E.DOMAIN):
        host, port = _split_ip_port(v) if t is E.IP else (v, None)
        if t is E.DOMAIN and (m := _HOST_PORT.match(v)) and (port := _port(m.group(2))):
            host = m.group(1)
        v = host
        if port:
            meta["puerto"] = port
    try:
        return Detection(Entity(t, v, meta=meta), 100, "tipo forzado con --type")
    except ValueError as e:
        return _err(f"{v!r} no es un {forced} válido: {e}")


def _phone(v: str, region: str | None) -> Detection | None:
    digits = re.sub(r"[\s().-]", "", v)
    solo = digits.removeprefix("+")
    if not (solo.isdigit() and 8 <= len(solo) <= 15):
        return None
    try:
        if digits.startswith("+"):
            num = phonenumbers.parse(digits, None)
            valid = phonenumbers.is_valid_number(num)
            return Detection(Entity(E.PHONE, v), 90 if valid else 75,
                             "prefijo internacional, número válido" if valid
                             else "prefijo internacional, número sin validar")
        if region:
            num = phonenumbers.parse(digits, region.upper())
            if phonenumbers.is_valid_number(num):
                return Detection(Entity(E.PHONE, v, meta={"region": region.upper()}), 80,
                                 f"número válido en la región {region.upper()}")
    except phonenumbers.NumberParseException:
        pass
    return Detection(Entity(E.PHONE, v), 40, "solo dígitos, sin prefijo ni región válida")


def detect(value: str, forced: str | None = None, *, phone_region: str | None = None) -> Detection:
    """Clasifica ``value``. Nunca lanza: los fallos son ``Detection(None, 0, motivo)``."""
    v = clean_input(value or "")
    if not v:
        return _err("objetivo vacío")
    if forced:
        return _forced(v, forced)
    try:
        return _heuristic(v, phone_region)
    except ValueError as e:
        return _err(str(e))


def _heuristic(v: str, region: str | None) -> Detection:
    if v.lower().startswith("mailto:"):
        correo = v[7:].split("?", 1)[0].strip()
        if (ent := Entity.maybe(E.EMAIL, correo)) is None:
            return _err(f"correo no válido tras mailto: {correo!r}")
        return Detection(ent, 95, "prefijo mailto:")
    has_scheme = bool(_SCHEME.match(v))
    # 1. una ruta que existe gana a todo
    if not has_scheme:
        p = Path(v).expanduser()
        try:
            hit = p.is_file()
        except OSError:
            hit = False
        if hit and (kind := _file_kind(p)) is not None:
            por_ext = p.suffix.lower() in IMAGE_EXT | DOC_EXT
            return Detection(Entity(kind, str(p.resolve())), 100 if por_ext else 90,
                             "archivo existente" if por_ext else "archivo existente, tipo por contenido")
    if has_scheme:
        return Detection(Entity(E.URL, v), 95, "esquema de URL explícito")
    # 2. la extensión sola no basta: archivo que no existe → error (salvo host con ruta: example.com/a.pdf)
    ext = Path(v.replace("\\", "/")).suffix.lower()
    host_first = v.split("/", 1)[0]
    if ext in IMAGE_EXT | DOC_EXT and not ("/" in v and Entity.maybe(E.DOMAIN, host_first)):
        return _err(f"el archivo no existe: {v}")
    if _ASN.match(v):
        return Detection(Entity(E.ASN, v), 95, "formato ASN")
    if _ASN_MAL.match(v):
        return _err(f"ASN mal formado: {v}")
    # 3. cripto antes que hash: 0x + 40 hex es una dirección, nunca un hash
    if _EVM.match(v):
        return Detection(Entity(E.CRYPTO, v), 85, "0x + 40 hex (dirección EVM)")
    if v.lower().startswith("bc1") and _bech32_ok(v):
        return Detection(Entity(E.CRYPTO, v), 90, "dirección Bech32 válida")
    if _base58check_ok(v):
        return Detection(Entity(E.CRYPTO, v), 90, "dirección Base58Check válida")
    if _HEX.match(v) and not v.isdigit():
        return Detection(Entity(E.HASH, v), 50, "alfabeto hex")
    # 4. red
    ip, port = _split_ip_port(v)
    try:
        ipaddress.ip_address(ip)
        meta = {"puerto": port} if port else {}
        return Detection(Entity(E.IP, ip, meta=meta), 95 if port else 100,
                         "IP con puerto" if port else "dirección IP")
    except ValueError:
        pass
    if "/" in v:
        try:
            ipaddress.ip_network(v, strict=False)
            return Detection(Entity(E.CIDR, v), 95, "notación CIDR")
        except ValueError:
            pass
    if "@" in v and not v.startswith("@") and (ent := Entity.maybe(E.EMAIL, v)) is not None:
        return Detection(ent, 95, "formato de correo")
    if (ph := _phone(v, region)) is not None:
        return ph
    if "/" in v and Entity.maybe(E.DOMAIN, host_first.split(":")[0]):
        return Detection(Entity(E.URL, v), 75, "host con ruta y sin esquema")
    if "." in v and not v.startswith("@") and " " not in v:
        m = _HOST_PORT.match(v)
        host, port = (m.group(1), _port(m.group(2))) if m else (v, None)
        if (ent := Entity.maybe(E.DOMAIN, host, meta={"puerto": port} if port else {})) is not None:
            return Detection(ent, 85 if port else 90, "dominio con puerto" if port else "dominio con punto y TLD")
    # 5. personas y alias
    toks = v.split()
    if len(toks) >= 2:
        if Entity.maybe(E.DOMAIN, toks[0].split("/", 1)[0].split(":")[0]) and "." in toks[0]:
            ruta = "/".join(t.strip("/") for t in toks[1:])
            if "/" in toks[0]:
                return Detection(Entity(E.URL, v), 75, "host con ruta y sin esquema")
            return Detection(Entity(E.URL, f"{toks[0]}/{ruta}"), 55,
                             "host seguido de ruta separada por espacio")
        if sum(1 for t in toks if _WORD.match(t)) >= 2 and all(_TOKEN.match(t) for t in toks):
            return Detection(Entity(E.PERSON, v), 75 if len(toks) >= 3 else 65,
                             f"{len(toks)} palabras alfabéticas")
        return _err(f"no se reconoce el objetivo: {v}")
    if v.startswith("@") and _USER.match(v[1:]):
        return Detection(Entity(E.USERNAME, v), 85, "prefijo @")
    if _USER.match(v):
        return Detection(Entity(E.USERNAME, v), 55, "token único sin punto, espacio ni @")
    return _err(f"no se reconoce el objetivo: {v}")
