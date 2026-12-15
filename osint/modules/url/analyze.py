from __future__ import annotations

import re
from html import unescape
from urllib.parse import urlsplit

from ...core.models import E, Entity, Result, Sev, result
from ...core.registry import module
from ...core.util import is_public_ip

M = "url.analyze"
SHORTENERS = {"bit.ly", "t.co", "tinyurl.com", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly",
              "cutt.ly", "shorturl.at", "t.ly", "rb.gy"}


@module("analyze", "url", (E.URL,), "Sigue redirecciones, título, destino final y dominio")
async def run(ent: Entity, http, cfg) -> list[Result]:
    out: list[Result] = []
    host = urlsplit(ent.value).hostname or ""
    if host in SHORTENERS:
        out.append(result(M, "url", ent, f"URL acortada ({host})", kind="finding", severity=Sev.LOW,
                          note="Los acortadores ocultan el destino real: se ha seguido la redirección."))
    r = None
    try:
        r = await http.client.get(ent.value, follow_redirects=True,
                                  headers={"User-Agent": "Mozilla/5.0"}, timeout=20)
    except Exception as exc:  # noqa: BLE001
        out.append(result(M, "url", ent, f"No se pudo abrir la URL: {type(exc).__name__}", kind="error"))
    if r is not None:
        chain = [str(h.url) for h in r.history] + [str(r.url)]
        m = re.search(r"<title[^>]*>(.*?)</title>", r.text[:200000], re.DOTALL | re.IGNORECASE)
        title = " ".join(unescape(m.group(1)).split())[:120] if m else ""
        out.append(result(M, "url", ent, f"HTTP {r.status_code} · {title or 'sin título'}"
                                         + (f" · {len(r.history)} redirección(es)" if r.history else ""),
                          kind="finding", data={"cadena": chain, "final": str(r.url),
                                                "content_type": r.headers.get("content-type"),
                                                "server": r.headers.get("server")},
                          source=str(r.url), confidence=90))
        final_host = r.url.host
        if final_host and final_host != host:
            out.append(result(M, "url", ent, f"Destino final en otro dominio: {final_host}",
                              kind="finding", severity=Sev.LOW, confidence=90))
        if re.search(r"type=[\"']password", r.text[:200000], re.IGNORECASE):
            out.append(result(M, "url", ent, "La página pide una contraseña", kind="finding",
                              severity=Sev.LOW, note="Si el dominio no es el oficial, puede ser phishing."))
        host = final_host or host
    for h in {host, urlsplit(ent.value).hostname or ""}:
        if not h:
            continue
        t = E.IP if is_public_ip(h) else E.DOMAIN
        e = Entity.maybe(t, h)
        if e:
            out.append(result(M, "url", ent, f"Host de la URL: {e.value}", kind="entity", entity=e,
                              confidence=95))
    return out
