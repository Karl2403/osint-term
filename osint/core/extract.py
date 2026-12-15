"""Extrae entidades de texto libre. Alimenta la recursión.

Solo se extraen tipos con poco ruido (correos, IP públicas y dominios). El
orquestador decide después si están dentro del alcance antes de investigarlos.
"""
from __future__ import annotations

import re

from .models import E, Entity
from .util import is_public_ip

PATTERNS = {
    E.EMAIL: re.compile(r"\b[\w.+-]{1,64}@[\w-]+(?:\.[\w-]+)*\.[a-z]{2,24}\b", re.IGNORECASE),
    E.IP: re.compile(r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])"),
    E.DOMAIN: re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b", re.IGNORECASE),
}

SKIP_DOMAINS = {"example.com", "example.org", "localhost", "schema.org", "w3.org",
                "googleapis.com", "gstatic.com", "sentry.io", "wixpress.com"}
SKIP_SUFFIX = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".css", ".js", ".ico", ".woff",
               ".woff2", ".json", ".xml", ".php", ".html", ".htm", ".txt", ".webp", ".map")


def harvest(text: str, source: str, parent: Entity, depth: int) -> list[Entity]:
    found: dict[str, Entity] = {}
    text = text or ""
    for etype, rx in PATTERNS.items():
        for m in rx.finditer(text):
            raw = m.group(0)
            low = raw.lower()
            if low.endswith(SKIP_SUFFIX):
                continue
            if etype is E.DOMAIN:
                # no confundir con la parte de dominio de un correo
                if m.start() > 0 and text[m.start() - 1] == "@":
                    continue
                if low in SKIP_DOMAINS or low.rsplit(".", 1)[-1].isdigit():
                    continue
            if etype is E.EMAIL and low.split("@", 1)[1] in SKIP_DOMAINS:
                continue
            if etype is E.IP and not is_public_ip(raw):
                continue
            try:
                ent = Entity(etype, raw, depth=depth, parent=parent.key, source=source)
            except ValueError:
                continue
            if ent.key != parent.key:
                found.setdefault(ent.key, ent)
    return list(found.values())
