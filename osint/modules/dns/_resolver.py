"""Resolución DNS asíncrona compartida por los módulos dns.*"""
from __future__ import annotations

import dns.asyncresolver
import dns.exception
import dns.resolver

NXDOMAIN = "NXDOMAIN"


def resolver(lifetime: float = 6.0) -> dns.asyncresolver.Resolver:
    try:
        r = dns.asyncresolver.Resolver()
    except dns.resolver.NoResolverConfiguration:
        r = dns.asyncresolver.Resolver(configure=False)
        r.nameservers = ["1.1.1.1", "8.8.8.8"]
    r.lifetime = lifetime
    r.timeout = min(3.0, lifetime)
    return r


async def query(name: str, rtype: str, lifetime: float = 6.0) -> list[str]:
    """Lista de respuestas en texto; [] si no hay; ['NXDOMAIN'] si el nombre no existe."""
    try:
        ans = await resolver(lifetime).resolve(name, rtype)
        return [r.to_text() for r in ans]
    except dns.resolver.NXDOMAIN:
        return [NXDOMAIN]
    except (dns.exception.DNSException, OSError, ValueError):
        return []


def txt_value(record: str) -> str:
    """'"v=spf1 " "include:x -all"' -> 'v=spf1 include:x -all'"""
    parts = []
    buf, inq, esc = "", False, False
    for ch in record:
        if esc:
            buf += ch
            esc = False
        elif ch == "\\":
            esc = True
        elif ch == '"':
            if inq:
                parts.append(buf)
                buf = ""
            inq = not inq
        elif inq:
            buf += ch
    if not parts and not inq:
        return record.strip()
    return "".join(parts)
