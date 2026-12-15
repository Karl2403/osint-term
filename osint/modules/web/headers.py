from __future__ import annotations

import re
from html import unescape

from ...core.models import E, Entity, Result, Sev, result
from ...core.registry import module
from ._fetch import homepage

M = "web.headers"
REVEAL = {"server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator",
          "via", "x-drupal-cache", "x-litespeed-cache", "x-runtime", "x-backend-server"}
HOSTING = {"cf-ray": "Cloudflare", "x-amz-cf-id": "Amazon CloudFront", "x-github-request-id": "GitHub Pages",
           "x-vercel-id": "Vercel", "x-nf-request-id": "Netlify", "x-wix-request-id": "Wix",
           "x-shopify-stage": "Shopify", "x-varnish": "Varnish", "x-fastly-request-id": "Fastly",
           "x-azure-ref": "Azure Front Door", "x-goog-generation": "Google Cloud Storage",
           "x-amz-request-id": "Amazon S3", "x-akamai-transformed": "Akamai"}
SECURITY = {
    "strict-transport-security": Sev.LOW, "content-security-policy": Sev.LOW,
    "x-frame-options": Sev.LOW, "x-content-type-options": Sev.LOW,
    "referrer-policy": Sev.INFO, "permissions-policy": Sev.INFO,
}
BODY_TECH = {
    "WordPress": r"wp-content/|wp-includes/", "Joomla": r"/media/jui/|Joomla!",
    "Drupal": r"Drupal\.settings|/sites/default/files", "Shopify": r"cdn\.shopify\.com",
    "Wix": r"static\.wixstatic\.com", "Squarespace": r"static1\.squarespace\.com",
    "React": r"data-reactroot|__REACT_DEVTOOLS|react-dom", "Next.js": r"__NEXT_DATA__|/_next/static",
    "Nuxt": r"__NUXT__|/_nuxt/", "Angular": r"ng-version=", "Vue.js": r"data-v-[0-9a-f]{8}",
    "jQuery": r"jquery[.-]\d|jquery\.min\.js", "Bootstrap": r"bootstrap(\.min)?\.(css|js)",
    "Google Analytics": r"googletagmanager\.com/gtag|google-analytics\.com",
    "Google Tag Manager": r"googletagmanager\.com/gtm\.js", "Cloudflare": r"cdn-cgi/",
    "PrestaShop": r"prestashop", "Magento": r"Mage\.Cookies|/static/version\d+/",
    "Laravel": r"laravel_session", "Hotjar": r"static\.hotjar\.com", "HubSpot": r"js\.hs-scripts\.com",
}


@module("headers", "web", (E.DOMAIN, E.URL), "Cabeceras HTTP, cookies, título y tecnologías")
async def run(ent: Entity, http, cfg) -> list[Result]:
    if ent.type is E.URL:
        url = ent.value
        status, headers, body = await http.get(url, quiet=True, retries=1)
    else:
        url, status, headers, body = await homepage(http, ent.value)
    if not status:
        return [result(M, "web", ent, "Sin servicio web accesible (https/http)")]
    low = {k.lower(): v for k, v in headers.items()}
    title = ""
    m = re.search(r"<title[^>]*>(.*?)</title>", body or "", re.DOTALL | re.IGNORECASE)
    if m:
        title = " ".join(unescape(m.group(1)).split())[:120]
    out = [result(M, "web", ent, f"HTTP {status} · {title or 'sin título'}",
                  data={"url": url, "headers": low}, source=url, confidence=95)]

    for k in sorted(REVEAL & low.keys()):
        out.append(result(M, "web", ent, f"Tecnología visible en cabecera: {k}={low[k][:80]}",
                          kind="finding", severity=Sev.LOW, confidence=90))
    hosting = sorted({v for k, v in HOSTING.items() if k in low})
    if hosting:
        out.append(result(M, "web", ent, f"Alojamiento/CDN: {', '.join(hosting)}", kind="finding",
                          severity=Sev.INFO, confidence=90,
                          note="Servicio que sirve la web; con CDN la IP real del servidor queda oculta."))
    gen = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', body or "", re.IGNORECASE)
    if gen:
        out.append(result(M, "web", ent, f"Tecnología (meta generator): {gen.group(1)[:80]}",
                          kind="finding", severity=Sev.LOW, confidence=90))
    techs = [name for name, rx in BODY_TECH.items() if re.search(rx, body or "", re.IGNORECASE)]
    if techs:
        out.append(result(M, "web", ent, f"Tecnologías detectadas: {', '.join(techs)}",
                          kind="finding", severity=Sev.INFO, data={"tech": techs}, confidence=75))

    if url.startswith("https"):
        for h, sev in SECURITY.items():
            if h not in low:
                out.append(result(M, "web", ent, f"Falta cabecera de seguridad: {h}",
                                  kind="finding", severity=sev, confidence=90))
    else:
        out.append(result(M, "web", ent, "La web solo responde por HTTP (sin cifrar)",
                          kind="finding", severity=Sev.MED, confidence=85,
                          note="El tráfico viaja en claro: credenciales y cookies se pueden interceptar."))

    raw_cookie = low.get("set-cookie", "")
    cookies = [c for c in re.split(r",\s*(?=[A-Za-z0-9_.-]+=)", raw_cookie) if "=" in c]
    for c in cookies[:15]:
        name = c.split("=", 1)[0].strip()
        flags = c.lower()
        missing = [f for f in ("secure", "httponly") if f not in flags]
        if missing and url.startswith("https"):
            out.append(result(M, "web", ent, f"Cookie sin {'/'.join(missing)}: {name}",
                              kind="finding", severity=Sev.LOW, confidence=80))

    for em in sorted(set(re.findall(r"mailto:([\w.+-]+@[\w-]+\.[\w.-]+)", body or "")))[:10]:
        e = Entity.maybe(E.EMAIL, em)
        if e:
            out.append(result(M, "web", ent, f"Correo publicado en la web: {e.value}",
                              kind="entity", entity=e, confidence=90))
    for net, rx in {"LinkedIn": r"linkedin\.com/(?:company|in)/[\w%-]+",
                    "Facebook": r"facebook\.com/[\w.-]{3,}", "Instagram": r"instagram\.com/[\w.]{2,}",
                    "X/Twitter": r"(?:twitter|x)\.com/[\w]{2,}", "YouTube": r"youtube\.com/(?:@|c/|channel/)[\w-]+",
                    "TikTok": r"tiktok\.com/@[\w.]+", "GitHub": r"github\.com/[\w-]{2,}"}.items():
        links = sorted(set(re.findall(rx, body or "", re.IGNORECASE)))[:3]
        for link in links:
            if any(x in link.lower() for x in ("/sharer", "/share", "/intent", "/plugins", "/tr?")):
                continue
            out.append(result(M, "web", ent, f"Red social enlazada ({net}): {link}",
                              kind="finding", severity=Sev.INFO, source=f"https://{link}",
                              confidence=85))
    return out
