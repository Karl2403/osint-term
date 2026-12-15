"""Entidades, resultados y severidad. Todo el pipeline habla este idioma."""
from __future__ import annotations

import enum
import ipaddress
import re
import time
import uuid
from dataclasses import asdict, dataclass, field
from typing import Any
from urllib.parse import urlsplit, urlunsplit


class E(str, enum.Enum):
    DOMAIN = "domain"
    IP = "ip"
    CIDR = "cidr"
    EMAIL = "email"
    USERNAME = "username"
    PERSON = "person"
    PHONE = "phone"
    COMPANY = "company"
    URL = "url"
    HASH = "hash"
    CERT = "cert"
    ASN = "asn"
    CRYPTO = "crypto"
    IMAGE = "image"
    DOC = "doc"
    SOCIAL = "social"


class Sev(str, enum.Enum):
    INFO = "info"
    LOW = "low"
    MED = "medium"
    HIGH = "high"
    CRIT = "critical"


SEV_RANK = {Sev.CRIT: 0, Sev.HIGH: 1, Sev.MED: 2, Sev.LOW: 3, Sev.INFO: 4}

_DOMAIN_RX = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+"
                        r"(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$")
_EMAIL_RX = re.compile(r"^[^@\s]{1,64}@[^@\s]+\.[^@\s]+$")


@dataclass(slots=True)
class Entity:
    type: E
    value: str
    depth: int = 0
    parent: str | None = None
    source: str = "seed"
    meta: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.value = self.normalize(self.type, self.value)
        if self.type is E.DOMAIN:
            self.meta.setdefault("host_original", self.value)

    @staticmethod
    def normalize(t: E, v: str) -> str:
        v = str(v).strip()
        if t not in (E.IMAGE, E.DOC, E.PERSON, E.COMPANY):
            v = v.strip(".,;:()<>\"'[]{}")
        if not v:
            raise ValueError("valor vacío")
        if t is E.IP:
            return str(ipaddress.ip_address(v))
        if t is E.CIDR:
            return str(ipaddress.ip_network(v, strict=False))
        if t is E.DOMAIN:
            v = v.lower().rstrip(".").removeprefix("*.")
            try:
                v = v.encode("idna").decode("ascii")
            except UnicodeError:
                pass
            if not _DOMAIN_RX.match(v):
                raise ValueError(f"dominio no válido: {v}")
            return v
        if t is E.EMAIL:
            v = v.lower().removeprefix("mailto:")
            if not _EMAIL_RX.match(v):
                raise ValueError(f"correo no válido: {v}")
            return v
        if t is E.USERNAME:
            v = v.lstrip("@").lower()
            if not v or " " in v:
                raise ValueError(f"usuario no válido: {v}")
            return v
        if t is E.ASN:
            v = v.upper().removeprefix("AS")
            if not v.isdigit():
                raise ValueError(f"ASN no válido: {v}")
            return f"AS{int(v)}"
        if t is E.URL:
            p = urlsplit(v)
            if not p.scheme:
                p = urlsplit("https://" + v)
            if not p.netloc:
                raise ValueError(f"URL no válida: {v}")
            return urlunsplit((p.scheme.lower(), p.netloc.lower(), p.path or "/", p.query, ""))
        if t is E.HASH:
            v = v.lower()
            if not re.fullmatch(r"[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64}", v):
                raise ValueError(f"hash no válido: {v}")
            return v
        if t is E.PHONE:
            return re.sub(r"[\s().-]", "", v)
        if t in (E.PERSON, E.COMPANY):
            return " ".join(v.split())
        return v

    @classmethod
    def maybe(cls, t: E, v: Any, **kw: Any) -> Entity | None:
        """Entidad o None si el valor no es válido (no lanza excepción)."""
        try:
            return cls(t, str(v), **kw)
        except (ValueError, TypeError):
            return None

    @property
    def key(self) -> str:
        """Identidad de la entidad. Los dominios se comparan sin ``www.``: ``www.x.com`` y ``x.com``
        son la misma entidad aunque ``value`` conserve el host original."""
        v = self.value.removeprefix("www.") if self.type is E.DOMAIN else self.value
        return f"{self.type.value}:{v}"

    @property
    def host(self) -> str | None:
        if self.type in (E.DOMAIN, E.IP):
            return self.value
        if self.type is E.URL:
            return urlsplit(self.value).hostname
        if self.type is E.EMAIL:
            return self.value.rsplit("@", 1)[-1]
        return None

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["type"] = self.type.value
        return d


@dataclass(slots=True)
class Result:
    module: str
    category: str
    entity: Entity
    title: str
    kind: str = "data"          # data | finding | entity | error
    data: dict[str, Any] = field(default_factory=dict)
    severity: Sev = Sev.INFO
    confidence: int = 60
    source: str | None = None
    source_kind: str = ""       # url | local | derived (vacío: se infiere del esquema de source)
    note: str = ""              # explicación en lenguaje llano (opcional)
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    ts: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["entity"] = self.entity.to_dict()
        d["severity"] = self.severity.value
        return d


def result(module: str, cat: str, ent: Entity, title: str, **kw: Any) -> Result:
    """Crea un Result. Si se pasa entity=..., es la entidad descubierta."""
    kw.setdefault("entity", ent)
    return Result(module=module, category=cat, title=title, **kw)
