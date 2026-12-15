from __future__ import annotations

import re
from html import unescape
from urllib.parse import quote, quote_plus

from ...core.models import E, Entity, Result, Sev, result
from ...core.registry import module

M = "person.public"
UA = {"User-Agent": "osint-term/0.3 (investigacion local)"}
TAGS = re.compile(r"<[^>]+>")


def _tokens(name: str) -> list[str]:
    return [t for t in re.split(r"\W+", name.casefold()) if len(t) > 1]


def _matches(name: str, candidate: str) -> bool:
    """Todos los tokens del nombre buscado aparecen en el candidato."""
    cand = candidate.casefold()
    toks = _tokens(name)
    return bool(toks) and all(t in cand for t in toks)


def parse_wikipedia(data: dict, name: str, lang: str) -> list[dict]:
    rows = []
    for it in ((data or {}).get("query") or {}).get("search", []):
        title = it.get("title", "")
        if not _matches(name, title):
            continue
        rows.append({"titulo": title, "extracto": unescape(TAGS.sub("", it.get("snippet", "")))[:300],
                     "url": f"https://{lang}.wikipedia.org/wiki/{quote(title.replace(' ', '_'))}",
                     "palabras": it.get("wordcount")})
    return rows


def parse_wikidata(data: dict, name: str) -> list[dict]:
    rows = []
    for it in (data or {}).get("search", []):
        label = it.get("label", "")
        if not _matches(name, label):
            continue
        rows.append({"id": it.get("id"), "etiqueta": label, "descripcion": it.get("description", ""),
                     "url": f"https://www.wikidata.org/wiki/{it.get('id')}"})
    return rows


def parse_openalex(data: dict, name: str) -> list[dict]:
    rows = []
    for a in (data or {}).get("results", []):
        if not _matches(name, a.get("display_name", "")):
            continue
        inst = [i.get("display_name") for i in a.get("last_known_institutions") or [] if i.get("display_name")]
        rows.append({"nombre": a["display_name"], "url": a.get("id"), "orcid": a.get("orcid"),
                     "trabajos": a.get("works_count"), "citas": a.get("cited_by_count"),
                     "instituciones": inst})
    return rows


def parse_orcid(data: dict, name: str) -> list[dict]:
    rows = []
    for it in (data or {}).get("expanded-result") or []:
        full = f"{it.get('given-names', '')} {it.get('family-names', '')}".strip()
        if not _matches(name, full):
            continue
        rows.append({"nombre": full, "orcid": it.get("orcid-id"),
                     "url": f"https://orcid.org/{it.get('orcid-id')}",
                     "instituciones": it.get("institution-name") or []})
    return rows


def parse_github(data: dict) -> list[dict]:
    return [{"usuario": u["login"], "url": u.get("html_url"), "avatar": u.get("avatar_url"),
             "tipo": u.get("type")}
            for u in (data or {}).get("items", []) if u.get("login")]


@module("public", "person", (E.PERSON,),
        "Fuentes abiertas por nombre: Wikipedia, Wikidata, OpenAlex, ORCID, GitHub", max_depth=1)
async def run(ent: Entity, http, cfg) -> list[Result]:
    name = ent.value
    q = quote_plus(name)
    out: list[Result] = []
    gh_headers = {**UA, "Accept": "application/vnd.github+json"}
    if cfg["keys"].get("github"):
        gh_headers["Authorization"] = f"Bearer {cfg['keys']['github']}"
    orcid_q = quote_plus(" AND ".join(f"{k}:{v}" for k, v in
                                      zip(("given-names", "family-name"),
                                          (name.split()[0], name.split()[-1]), strict=False)))
    calls = {
        "wikipedia_es": f"https://es.wikipedia.org/w/api.php?action=query&list=search&srsearch=%22{q}%22&format=json&srlimit=5",
        "wikipedia_en": f"https://en.wikipedia.org/w/api.php?action=query&list=search&srsearch=%22{q}%22&format=json&srlimit=5",
        "wikidata": f"https://www.wikidata.org/w/api.php?action=wbsearchentities&search={q}&language=es&uselang=es&format=json&limit=5",
        "openalex": f"https://api.openalex.org/authors?search={q}&per-page=5",
        "orcid": f"https://pub.orcid.org/v3.0/expanded-search/?q={orcid_q}&rows=5",
        "github": f"https://api.github.com/search/users?q={q}+in:fullname&per_page=5",
    }
    heads = {"orcid": {**UA, "Accept": "application/json"}, "github": gh_headers}
    import asyncio
    raw = await asyncio.gather(*(http.get_json(u, headers=heads.get(k, UA)) for k, u in calls.items()),
                               return_exceptions=True)
    data = {k: (None if isinstance(v, BaseException) else v) for k, v in zip(calls, raw, strict=True)}

    def emit(title: str, source: str | None, d: dict, sev: Sev = Sev.LOW, conf: int = 45) -> None:
        out.append(result(M, "person", ent, title, kind="finding", severity=sev, source=source,
                          data=d, confidence=conf,
                          note="Coincidencia por nombre: puede ser un homónimo; verifica antes de atribuir."))

    for lang in ("es", "en"):
        for r in parse_wikipedia(data[f"wikipedia_{lang}"] or {}, name, lang):
            emit(f"Wikipedia ({lang}): {r['titulo']}", r["url"], r, conf=60)
    for r in parse_wikidata(data["wikidata"] or {}, name):
        emit(f"Wikidata {r['id']}: {r['descripcion'] or r['etiqueta']}", r["url"], r, conf=60)
    for r in parse_openalex(data["openalex"] or {}, name):
        emit(f"OpenAlex: {r['nombre']} · {r['trabajos']} trabajos"
             + (f" · {', '.join(r['instituciones'])}" if r["instituciones"] else ""), r["url"], r)
    for r in parse_orcid(data["orcid"] or {}, name):
        emit(f"ORCID {r['orcid']}: {r['nombre']}", r["url"], r)
    for r in parse_github(data["github"] or {}):
        emit(f"GitHub (mismo nombre): @{r['usuario']}", r["url"], r, Sev.INFO, 35)
    if not out:
        out.append(result(M, "person", ent, "Sin coincidencias en fuentes abiertas por nombre",
                          severity=Sev.INFO, confidence=50))
    return out
