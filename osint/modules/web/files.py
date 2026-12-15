from __future__ import annotations

import re

from ...core.models import E, Entity, Result, Sev, result
from ...core.registry import module

M = "web.files"


@module("files", "web", (E.DOMAIN,), "robots.txt, sitemap.xml, security.txt y humans.txt",
        max_depth=1)
async def run(ent: Entity, http, cfg) -> list[Result]:
    out: list[Result] = []
    base = ""
    for scheme in ("https", "http"):
        st, _, _ = await http.get(f"{scheme}://{ent.value}/", quiet=True, retries=1)
        if st:
            base = f"{scheme}://{ent.value}"
            break
    if not base:
        return []

    st, _, body = await http.get(f"{base}/robots.txt", quiet=True)
    if st == 200 and re.search(r"(?im)^\s*(user-agent|disallow|allow|sitemap)\s*:", body):
        dis = sorted(set(re.findall(r"(?im)^\s*disallow\s*:\s*(\S+)", body)))
        sitemaps = re.findall(r"(?im)^\s*sitemap\s*:\s*(\S+)", body)
        out.append(result(M, "web", ent, f"robots.txt: {len(dis)} rutas ocultas a buscadores",
                          kind="finding", severity=Sev.LOW if dis else Sev.INFO,
                          data={"disallow": dis[:100], "sitemaps": sitemaps}, source=f"{base}/robots.txt",
                          note="Las rutas 'Disallow' señalan zonas que el dueño no quiere indexar "
                               "(paneles, staging, backups…).", confidence=95))
        interesting = [d for d in dis if re.search(r"admin|backup|old|test|dev|staging|private|"
                                                   r"api|config|login|panel|intranet|\.sql|\.bak", d, re.IGNORECASE)]
        if interesting:
            out.append(result(M, "web", ent, f"robots.txt revela rutas sensibles: {', '.join(interesting[:8])}",
                              kind="finding", severity=Sev.MED, data={"rutas": interesting},
                              source=f"{base}/robots.txt", confidence=80))

    st, _, body = await http.get(f"{base}/sitemap.xml", quiet=True)
    if st == 200 and ("<urlset" in body or "<sitemapindex" in body):
        locs = re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", body)
        out.append(result(M, "web", ent, f"sitemap.xml: {len(locs)} URLs", data={"urls": locs[:100]},
                          source=f"{base}/sitemap.xml", confidence=95))

    for path in ("/.well-known/security.txt", "/security.txt"):
        st, _, body = await http.get(f"{base}{path}", quiet=True)
        if st == 200 and re.search(r"(?im)^\s*contact\s*:", body):
            contacts = re.findall(r"(?im)^\s*contact\s*:\s*(\S+)", body)
            out.append(result(M, "web", ent, f"security.txt publicado: {', '.join(contacts)[:100]}",
                              data={"contenido": body[:1500]}, source=f"{base}{path}",
                              note="Canal oficial para reportar vulnerabilidades (buena práctica).",
                              confidence=95))
            for c in contacts:
                e = Entity.maybe(E.EMAIL, c.removeprefix("mailto:"))
                if e:
                    out.append(result(M, "web", ent, f"Contacto de seguridad: {e.value}",
                                      kind="entity", entity=e, confidence=95))
            break

    st, _, body = await http.get(f"{base}/humans.txt", quiet=True)
    if st == 200 and body and "<html" not in body.lower()[:500]:
        out.append(result(M, "web", ent, "humans.txt publicado (equipo/créditos)",
                          kind="finding", severity=Sev.LOW, data={"contenido": body[:1500]},
                          source=f"{base}/humans.txt", confidence=85))
    return out
