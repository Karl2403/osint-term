from __future__ import annotations

import re
from html import unescape
from urllib.parse import parse_qs, quote, quote_plus, urlsplit

from ...core.models import E, Entity, Result, Sev, result
from ...core.registry import module

M = "person.search"
ANOMALY = -1
LINK = re.compile(r"<a[^>]+href=[\"']([^\"']+)[\"'][^>]*class=['\"]result-link['\"][^>]*>(.*?)</a>", re.DOTALL)
SNIPPET = re.compile(r"<td class=['\"]result-snippet['\"]>(.*?)</td>", re.DOTALL)
HTML_LINK = re.compile(r'<a[^>]+class="result__a"[^>]+href="([^"]+)"[^>]*>(.*?)</a>', re.DOTALL)
HTML_SNIPPET = re.compile(r'<a[^>]+class="result__snippet"[^>]*>(.*?)</a>', re.DOTALL)


def _clean(url: str) -> str:
    url = unescape(url)
    if "duckduckgo.com/l/" in url:
        q = parse_qs(urlsplit(url if url.startswith("http") else "https:" + url).query)
        url = q.get("uddg", [url])[0]
    return url


async def _attempt(http, method: str, url: str, body_data: str | None, link_rx: re.Pattern[str],
                   snip_rx: re.Pattern[str]) -> tuple[str, int, list, list]:
    """Lanza una consulta. Devuelve (url_consulta, status, hits, snippets).

    status es el HTTP real, o ANOMALY (-1) si el buscador respondió 200 con su página de anomalía.
    """
    consulta = url if not body_data else f"{url}?{body_data}"
    status, _, body = await http.request(
        method, url, body=body_data, quiet=True, retries=0,
        headers={"User-Agent": "Mozilla/5.0",
                 **({"Content-Type": "application/x-www-form-urlencoded"} if body_data else {})})
    if status != 200:
        return consulta, status, [], []
    if "anomaly" in (body or "")[:20000].lower():
        return consulta, ANOMALY, [], []
    return consulta, 200, link_rx.findall(body), snip_rx.findall(body)


@module("search", "person", (E.PERSON, E.USERNAME, E.EMAIL, E.COMPANY, E.PHONE),
        "Búsqueda web (DuckDuckGo) + enlaces a buscadores", max_depth=1)
async def run(ent: Entity, http, cfg) -> list[Result]:
    term = f'"{ent.value}"'
    if ent.type is E.PHONE:
        import phonenumbers
        try:
            n = phonenumbers.parse(ent.value, str(cfg.get("phone_region", "ES")))
            e164 = phonenumbers.format_number(n, phonenumbers.PhoneNumberFormat.E164)
            nat = phonenumbers.format_number(n, phonenumbers.PhoneNumberFormat.NATIONAL)
            term = f'"{e164}" OR "{nat}"'
        except phonenumbers.NumberParseException:
            pass
    out: list[Result] = []
    attempts = [
        ("GET", f"https://lite.duckduckgo.com/lite/?q={quote(term)}", None, LINK, SNIPPET),
        ("POST", "https://html.duckduckgo.com/html/", f"q={quote_plus(term)}", HTML_LINK, HTML_SNIPPET),
    ]
    consulta: str = ""
    hits: list = []
    snippets: list = []
    vacia: str | None = None      # consulta que respondió 200 sin resultados
    for method, url, body_data, link_rx, snip_rx in attempts:
        consulta, status, hits, snippets = await _attempt(http, method, url, body_data, link_rx, snip_rx)
        if hits:
            break
        if status == 200 and vacia is None:
            vacia = consulta
    # consulta = la última intentada (la que dio resultados, o la segunda si ninguna los dio)
    for i, (url, title) in enumerate(hits[:15]):
        url = _clean(url)
        if not url.startswith("http") or "duckduckgo.com" in url:
            continue
        clean = re.sub(r"<[^>]+>", "", unescape(title)).strip()
        snip = re.sub(r"<[^>]+>", "", unescape(snippets[i])).strip() if i < len(snippets) else ""
        out.append(result(M, "person", ent, f"Web: {clean[:90] or url}", kind="finding",
                          severity=Sev.INFO, source=url, source_kind="url",
                          data={"extracto": snip[:300], "consulta": consulta},
                          confidence=50,
                          note="Resultado de buscador: comprueba que se refiere a tu objetivo."))
    if not hits and vacia is not None:
        out.append(result(M, "person", ent, "Sin resultados en el buscador", source=vacia,
                          source_kind="url", data={"consulta": vacia},
                          note="El buscador respondió con normalidad pero sin resultados para esta consulta."))
    elif not hits:
        out.append(result(M, "person", ent,
                          "El buscador limitó la consulta automática: usa los enlaces de búsqueda",
                          source=consulta, source_kind="url", data={"consulta": consulta},
                          note="Los buscadores bloquean ráfagas de consultas automáticas; "
                               "los enlaces siguientes abren la búsqueda en tu navegador."))
    engines = {
        "Google": f"https://www.google.com/search?q={quote_plus(term)}",
        "Bing": f"https://www.bing.com/search?q={quote_plus(term)}",
        "Yandex": f"https://yandex.com/search/?text={quote_plus(term)}",
    }
    if ent.type in (E.PERSON, E.USERNAME):
        engines["LinkedIn (Google)"] = f"https://www.google.com/search?q={quote_plus(term + ' site:linkedin.com/in')}"
        engines["Redes (Google)"] = ("https://www.google.com/search?q=" + quote_plus(
            term + " site:instagram.com OR site:facebook.com OR site:x.com OR site:tiktok.com"))
    if ent.type is E.PERSON:
        engines["BOE/BORME"] = f"https://www.google.com/search?q={quote_plus(term + ' site:boe.es')}"
        engines["Documentos"] = f"https://www.google.com/search?q={quote_plus(term + ' filetype:pdf')}"
    for name, url in engines.items():
        fuente = vacia or consulta   # la consulta que respondió 200, no la que cayó con 429
        out.append(result(M, "person", ent, f"Buscar en {name}", source=fuente, source_kind="url",
                          data={"enlace": url, "consulta": fuente}, confidence=50))
    return out
