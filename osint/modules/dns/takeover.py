from __future__ import annotations

from ...core.models import E, Entity, Result, Sev, result
from ...core.registry import module
from ._resolver import NXDOMAIN, query

M = "dns.takeover"

# sufijo del CNAME -> texto que muestra el servicio cuando el recurso no está reclamado
FINGERPRINTS = {
    "s3.amazonaws.com": "NoSuchBucket",
    "s3-website": "NoSuchBucket",
    "github.io": "There isn't a GitHub Pages site here",
    "herokuapp.com": "No such app",
    "herokudns.com": "No such app",
    "azurewebsites.net": "404 Web Site not found",
    "cloudapp.net": "404 Web Site not found",
    "trafficmanager.net": "404 Web Site not found",
    "blob.core.windows.net": "The specified container does not exist",
    "readthedocs.io": "unknown to Read the Docs",
    "surge.sh": "project not found",
    "bitbucket.io": "Repository not found",
    "ghost.io": "Domain error",
    "myshopify.com": "Sorry, this shop is currently unavailable",
    "pantheonsite.io": "The gods are wise",
    "zendesk.com": "Help Center Closed",
    "wordpress.com": "Do you want to register",
    "fly.dev": "404 Not Found",
    "netlify.app": "Not Found - Request ID",
    "vercel.app": "DEPLOYMENT_NOT_FOUND",
    "webflow.io": "The page you are looking for doesn't exist or has been moved",
    "helpscoutdocs.com": "No settings were found for this company",
    "cargocollective.com": "404 Not Found",
    "uservoice.com": "This UserVoice subdomain is currently available",
    "agilecrm.com": "Sorry, this page is no longer available",
    "strikinglydns.com": "page not found",
    "unbouncepages.com": "The requested URL was not found on this server",
}


@module("takeover", "dns", (E.DOMAIN,), "CNAME colgante / secuestro de subdominio")
async def run(ent: Entity, http, cfg) -> list[Result]:
    cname = [c.rstrip(".").lower() for c in await query(ent.value, "CNAME") if c != NXDOMAIN]
    if not cname:
        return []
    target = cname[0]
    out: list[Result] = []

    # 1) CNAME colgante: el destino ya no existe
    tgt = await query(target, "A")
    if tgt == [NXDOMAIN]:
        out.append(result(M, "dns", ent, f"CNAME colgante -> {target} (NXDOMAIN)",
                          kind="finding", severity=Sev.HIGH, confidence=80,
                          data={"cname": target}))

    # 2) Huella del servicio sin reclamar
    for suffix, marker in FINGERPRINTS.items():
        if suffix in target:
            body = ""
            for scheme in ("https", "http"):
                status, _, body = await http.get(f"{scheme}://{ent.value}/", quiet=True,
                                                 use_cache=False, retries=1)
                if status:
                    break
            if body and marker.lower() in body.lower():
                out.append(result(M, "dns", ent, f"Posible secuestro: {suffix} sin reclamar",
                                  kind="finding", severity=Sev.CRIT, confidence=85,
                                  data={"cname": target, "huella": marker}))
            else:
                out.append(result(M, "dns", ent, f"Servicio externo vía CNAME: {suffix}",
                                  data={"cname": target}, confidence=80))
            break
    return out
