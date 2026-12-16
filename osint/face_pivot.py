"""Caras, etapa 4 (v1): nombre candidato, entidad person y pivotes desde los crudos.

- ``extract_name``: candidatos a nombre desde og:title, <title>, og:description,
  encabezados, títulos de los resultados de proveedor y slug de la URL.
- ``build_person``: entidad person candidata con aristas ``appears_in`` / ``same_as``
  y la justificación de cada una.
- ``is_known_person``: filtro opcional de figura pública (``exigir_figura_publica``, apagado
  por defecto: se pivota cualquier nombre candidato). Es el único sitio donde vive el filtro.
- ``enqueue_pivots`` / ``run_pivots``: jobs con los módulos del registro para la entidad
  (las mismas reglas de ``core.registry.select`` que usa el runner), con depth y budget.
  Las peticiones de los módulos leen primero ``datos/raw/<sha1>.html``; solo salen a red
  si el crudo no está y ``offline`` es falso.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import re
import unicodedata
from collections import defaultdict
from html import escape, unescape
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlencode, urlsplit

from . import face
from .core.models import E, Entity
from .core.registry import load_modules, select, skipped

KNOWN_FILE = Path("datos/personas_conocidas.json")
RAW_INDEX = (Path("datos/raw/indice_caras.json"), Path("fixtures/raw_index.json"))
NOT_PUBLIC = "no es figura pública verificable"
MIN_SITELINKS = 20      # refresco por red: humano en Wikidata con artículo en 20+ wikis

# Palabras con mayúscula que no forman parte de un nombre de persona.
STOP = {
    "the", "a", "an", "and", "of", "in", "on", "for", "from", "with", "to", "most", "iconic",
    "inspiring", "quotes", "history", "images", "image", "photo", "foto", "file", "news",
    "wikipedia", "wikimedia", "commons", "yandex", "linkedin", "facebook", "instagram",
    "twitter", "youtube", "tiktok", "home", "page", "search", "sites", "der", "die", "das",
    "el", "la", "los", "las", "le", "les", "del", "und", "new", "how", "why", "what",
}
_CAP = re.compile(r"[A-ZÀ-ÖØ-Þ][a-zß-öø-ÿ'’]+")
_SPLIT = re.compile(r"[\s_+|/\\,;:()\[\]\"«»“”–—-]+|(?<=\w)\.(?=\s|$)|%20")


# ── extracción ─────────────────────────────────────────────────────────
class _Meta(HTMLParser):
    """og:title, og:description, <title> y h1-h3 de una página."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.out: list[tuple[str, str]] = []
        self._tag: str | None = None
        self._buf: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "meta":
            a = {k.lower(): (v or "") for k, v in attrs}
            prop = (a.get("property") or a.get("name") or "").lower()
            if prop in ("og:title", "og:description") and a.get("content"):
                self.out.append((a["content"], prop))
        elif tag in ("title", "h1", "h2", "h3"):
            self._tag, self._buf = tag, []

    def handle_data(self, data: str) -> None:
        if self._tag:
            self._buf.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag == self._tag:
            text = " ".join("".join(self._buf).split())
            if text:
                self.out.append((text, self._tag))
            self._tag = None


def _slug(url: str) -> str:
    """Último tramo de la ruta, legible: /wiki/Angela_Merkel → 'Angela Merkel'."""
    try:
        path = urlsplit(url).path
    except ValueError:
        return ""
    last = unquote(path.rstrip("/").rsplit("/", 1)[-1])
    return re.sub(r"[_+-]+", " ", re.sub(r"\.[a-z0-9]{2,4}$", "", last, flags=re.IGNORECASE)).strip()


def _docs(raw: str, source_page: str, cfg: dict[str, Any] | None = None) -> list[tuple[str, str, str]]:
    """Textos donde buscar nombres: (texto, fuente, página donde aparece)."""
    docs: list[tuple[str, str, str]] = []
    matches: list[face.Match] = []
    stripped = raw.lstrip()
    if stripped.startswith("{"):
        matches = face.parse_tineye(raw)
    else:
        matches = face.parse_yandex(raw)
        if not matches and "pimeyes" in raw[:2000].lower():
            matches = face.parse_pimeyes(raw)     # la página es de PimEyes, no del sujeto: sin meta
        else:
            p = _Meta()
            try:
                p.feed(raw)
                p.close()
            except Exception:  # noqa: BLE001, S110 - HTML roto: lo que se haya leído vale
                pass
            docs += [(t, f, source_page) for t, f in p.out]
            if source_page:
                docs.append((_slug(source_page), "url", source_page))
    cara_min = float(face.thresholds(cfg)["cara_min"])
    for m in matches:
        cara = m.get("bloque") == "cara"
        sc = m.get("score")
        if cara and (m.get("bloqueado") or (sc is not None and face.norm_score(sc) < cara_min)):
            continue        # sin origen legible o bajo cara_min: no aporta nombre
        page = m.get("source_page") or ""
        prov = m.get("provider", "?") + (":cara" if cara else "")
        if m.get("title"):
            docs.append((m["title"], f"{prov}:title", page))
        if page:
            docs.append((_slug(page), f"{prov}:url", page))
    return [(unescape(t), f, pg) for t, f, pg in docs if t]


def _names(text: str) -> list[str]:
    """Secuencias de 2-3 palabras capitalizadas (bigramas y trigramas de cada tramo)."""
    out: list[str] = []
    run: list[str] = []
    for tok in [*_SPLIT.split(text), ""]:
        if _CAP.fullmatch(tok) and tok.lower() not in STOP:
            run.append(tok)
            continue
        for n in (2, 3):
            out += [" ".join(run[i:i + n]) for i in range(len(run) - n + 1)]
        run = []
    return out


def _candidates(raw: str, source_page: str, cfg: dict[str, Any] | None = None) -> list[tuple[str, str, str]]:
    """(nombre, fuente, página), ordenado por nº de páginas distintas que lo apoyan."""
    occ = [(n, f, pg) for t, f, pg in _docs(raw, source_page, cfg) for n in _names(t)]
    support: dict[str, set[str]] = defaultdict(set)
    for n, _, pg in occ:
        support[n].add(face.canonical_url(pg) if pg else "")
    seen: set[tuple[str, str, str]] = set()
    uniq = []
    for o in occ:
        if o not in seen:
            seen.add(o)
            uniq.append(o)
    return sorted(uniq, key=lambda o: (-len(support[o[0]]), o[0]))


def extract_name(raw_html: str) -> list[tuple[str, str]]:
    """Candidatos a nombre ``(valor, fuente)``, el más apoyado primero. Nunca lanza."""
    try:
        cands = _candidates(raw_html or "", "")
    except Exception:  # noqa: BLE001
        return []
    seen: set[tuple[str, str]] = set()
    out = []
    for n, f, _ in cands:
        if (n, f) not in seen:
            seen.add((n, f))
            out.append((n, f))
    return out


# ── entidad ────────────────────────────────────────────────────────────
def _fold(s: str) -> str:
    s = unicodedata.normalize("NFKD", s)
    return " ".join("".join(c for c in s if not unicodedata.combining(c)).casefold().split())


def _person_from(cands: list[tuple[str, str, str]], origin: str,
                 cfg: dict[str, Any] | None = None) -> Entity | None:
    if not cands:
        return None
    name = cands[0][0]
    mine = [(f, face.canonical_url(pg) if pg else "") for n, f, pg in cands if n == name]
    pages = sorted({pg for _, pg in mine if pg})
    key = f"person:{name}"
    edges: list[dict[str, str]] = []
    for pg in pages:
        fuentes = sorted({f for f, p in mine if p == pg})
        edges.append({"tipo": "appears_in", "de": key, "a": pg,
                      "justificacion": f"la cara buscada aparece en la página (origen: {origin}) "
                                       f"y el nombre sale de {', '.join(fuentes)}"})
        if _fold(_slug(pg)) == _fold(name):
            edges.append({"tipo": "same_as", "de": key, "a": pg,
                          "justificacion": "el slug de la URL es exactamente el nombre: "
                                           "la página trata de esta persona"})
    others = {n for n, _, _ in cands if n != name and _fold(name) in _fold(n)}
    for alt in sorted(others):
        edges.append({"tipo": "same_as", "de": key, "a": f"person:{alt}",
                      "justificacion": f"'{alt}' contiene el nombre completo '{name}'"})
    support = len(pages) or 1
    provs = sorted({f.split(":", 1)[0] for f, _ in mine} & set(face.PROVIDERS))
    # las caras de PimEyes (fuente "pimeyes:cara:…") nunca afirman un nombre por sí solas
    indep = {f.split(":", 1)[0] for f, _ in mine if ":cara:" not in f} & set(face.PROVIDERS)
    firme = len(indep) >= int(face.thresholds(cfg)["nombre_min_proveedores"])
    return Entity(E.PERSON, name, depth=1, source="face.pivot", meta={
        "candidata": not firme, "apoyo_paginas": support,
        "proveedores": provs, "afirmada": firme,
        "etiqueta": "identidad probable" if firme else "candidato",
        "fuentes": sorted({f for f, _ in mine}), "aristas": edges,
    })


def build_person(raw_html: str, source_page: str, cfg: dict[str, Any] | None = None) -> Entity | None:
    """Entidad person candidata del crudo (página o respuesta de proveedor), o None."""
    try:
        return _person_from(_candidates(raw_html or "", source_page, cfg), source_page or "crudo", cfg)
    except Exception:  # noqa: BLE001
        return None


def person_from_raws(raws: list[tuple[str, str]], cfg: dict[str, Any] | None = None) -> Entity | None:
    """Une los candidatos de varios crudos ``(texto, origen)`` en una sola entidad."""
    cands: list[tuple[str, str, str]] = []
    for raw, origin in raws:
        try:
            cands += _candidates(raw, origin if origin.startswith("http") else "", cfg)
        except Exception:  # noqa: BLE001, S112 - un crudo ilegible no tumba el resto
            continue
    support: dict[str, set[str]] = defaultdict(set)
    for n, _, pg in cands:
        support[n].add(face.canonical_url(pg) if pg else "")
    cands.sort(key=lambda o: (-len(support[o[0]]), o[0]))
    return _person_from(cands, ", ".join(o for _, o in raws), cfg)


# ── filtro de figura pública (único sitio) ─────────────────────────────
def _load_known(path: Path) -> dict[str, Any]:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"personas": []}


def _wikidata_public(name: str) -> dict[str, Any] | None:
    """Humano (P31=Q5) en Wikidata con artículo en MIN_SITELINKS+ wikis, o None."""
    api = "https://www.wikidata.org/w/api.php?"
    st, text = face.fetch(api + urlencode({"action": "wbsearchentities", "search": name,
                                           "language": "en", "type": "item", "limit": 3,
                                           "format": "json"}))
    if st != 200:
        return None
    ids = [h["id"] for h in json.loads(text).get("search", []) if _fold(h.get("label", "")) == _fold(name)]
    if not ids:
        return None
    st, text = face.fetch(api + urlencode({"action": "wbgetentities", "ids": "|".join(ids),
                                           "props": "claims|sitelinks", "format": "json"}))
    if st != 200:
        return None
    for qid, ent in json.loads(text).get("entities", {}).items():
        p31 = {c["mainsnak"].get("datavalue", {}).get("value", {}).get("id")
               for c in ent.get("claims", {}).get("P31", [])}
        if "Q5" in p31 and len(ent.get("sitelinks", {})) >= MIN_SITELINKS:
            return {"nombre": name, "wikidata": qid, "sitelinks": len(ent["sitelinks"])}
    return None


def is_known_person(name: str, *, refresh: bool = False, path: Path | None = None) -> bool:
    """¿Figura pública verificable? Lista local; con ``refresh``, consulta Wikidata y la amplía."""
    p = path or KNOWN_FILE
    data = _load_known(p)
    target = _fold(name)
    for per in data.get("personas", []):
        if target in {_fold(per.get("nombre", "")), *(_fold(a) for a in per.get("alias", []))}:
            return True
    if not refresh:
        return False
    try:
        hit = _wikidata_public(name)
    except Exception:  # noqa: BLE001 - sin red o respuesta rara: no verificable
        return False
    if hit:
        data.setdefault("personas", []).append(hit)
        try:
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        except OSError:
            pass
    return bool(hit)


# ── pivotes ────────────────────────────────────────────────────────────
class RawHttp:
    """Interfaz de ``core.http.Http`` que sirve desde ``datos/raw/`` y solo sale a red si falta."""

    def __init__(self, raw_dir: Path, offline: bool) -> None:
        self.raw_dir, self.offline = raw_dir, offline
        self.requests = 0       # peticiones reales a red
        self.from_raw = 0

    def _path(self, method: str, url: str, body: Any) -> Path:
        key = url if method == "GET" or body is None else f"{url}\n{body}"
        return self.raw_dir / f"{hashlib.sha1(key.encode()).hexdigest()}.html"

    async def request(self, method: str, url: str, *, body: Any = None, json_body: Any = None,
                      headers: dict[str, str] | None = None, **_: Any) -> tuple[int, dict[str, str], str]:
        method = method.upper()
        if json_body is not None:
            body = json.dumps(json_body)
        p = self._path(method, url, body)
        if p.is_file():
            self.from_raw += 1
            return 200, {}, p.read_text(encoding="utf-8", errors="replace")
        if self.offline:
            return 0, {}, ""
        self.requests += 1
        kw: dict[str, Any] = {"headers": headers or {}}
        if method != "GET" and body is not None:
            kw["content"] = body
        if method == "POST":
            kw["data"] = None       # fuerza POST en face.fetch
        st, text = await asyncio.to_thread(face.fetch, url, raw_dir=self.raw_dir, **kw)
        if st:
            try:
                p.write_text(text, encoding="utf-8")
            except OSError:
                pass
        return st, {}, text if st else ""

    async def get(self, url: str, **kw: Any) -> tuple[int, dict[str, str], str]:
        return await self.request("GET", url, **kw)

    async def post(self, url: str, **kw: Any) -> tuple[int, dict[str, str], str]:
        return await self.request("POST", url, **kw)

    async def get_json(self, url: str, **kw: Any) -> Any:
        st, _, text = await self.get(url, **kw)
        try:
            return json.loads(text) if st == 200 else None
        except ValueError:
            return None

    async def json_status(self, method: str, url: str, **kw: Any) -> tuple[int, Any]:
        st, _, text = await self.request(method, url, **kw)
        try:
            return st, json.loads(text)
        except ValueError:
            return st, None

    async def close(self) -> None:
        return None


def _cfg(config: dict[str, Any]) -> dict[str, Any]:
    config.setdefault("depth", 1)
    config.setdefault("budget", 20)
    config.setdefault("offline", False)
    config.setdefault("raw_dir", face.RAW_DIR)
    config.setdefault("cobertura", {})
    config.setdefault("gastado", 0)
    config.setdefault("refresh_known", not config["offline"])
    # Por defecto se pivota cualquier nombre candidato, sea o no figura pública: el encargo
    # (2026-12-16) es agotar la investigación sobre la persona identificada, no solo sobre
    # celebridades. Ver docs/decisiones/0008-pivote-sin-filtro-figura-publica.md.
    config.setdefault("exigir_figura_publica", False)
    # Contrato de todo módulo del registro: cfg["keys"] existe siempre (dict nombre→valor,
    # solo claves con valor real). Sin esto, cualquier módulo pivotado que lea una clave de
    # API (person.public, username.github, email.holehe, dns.securitytrails…) revienta con
    # KeyError en vez de degradar — bug real visto en pruebas (2026-12-16, imagen real).
    if config.get("keys") is None:
        from .core.config import load_keys
        config["keys"] = load_keys()
    return config


def enqueue_pivots(entity: Entity, config: dict[str, Any]) -> list[dict[str, Any]]:
    """Jobs para ``entity`` con los módulos que ``registry.select`` da para su tipo.

    config: depth, budget, offline, raw_dir, known_path, exigir_figura_publica; ``cobertura``
    y ``gastado`` se rellenan aquí y los comparten todos los jobs.
    """
    cfg = _cfg(config)
    cob = cfg["cobertura"]
    if entity.depth >= cfg["depth"]:
        cob[entity.key] = {"estado": "skipped", "motivo": f"profundidad {entity.depth} ≥ {cfg['depth']}"}
        return []
    if cfg["exigir_figura_publica"] and entity.type is E.PERSON and not is_known_person(
            entity.value, refresh=cfg["refresh_known"], path=cfg.get("known_path")):
        cob[entity.key] = {"estado": "skipped", "motivo": NOT_PUBLIC}
        return []
    load_modules()
    keys = set(cfg.get("keys") or ())
    for mid, why in skipped(entity.type, keys=keys).items():
        cob[f"{mid} → {entity.value}"] = {"estado": "skipped", "motivo": why}
    jobs = []
    for mod in select(entity.type, keys=keys, depth=entity.depth):
        label = f"{mod.id} → {entity.value}"
        if cfg["gastado"] >= cfg["budget"]:
            cob[label] = {"estado": "skipped", "motivo": f"budget {cfg['budget']} agotado"}
            continue
        cfg["gastado"] += 1
        jobs.append({"id": label, "modulo": mod.id, "entidad": entity, "config": cfg})
    return jobs


def run_pivots(job: dict[str, Any]) -> list[dict[str, Any]]:
    """Ejecuta un job; devuelve hallazgos (dicts). Sin resultados o con error: cobertura y []."""
    cfg = job.get("config") or _cfg({})
    cob = cfg.setdefault("cobertura", {})
    label = job.get("id", "?")
    try:
        from .core.registry import REGISTRY
        mod = REGISTRY[job["modulo"]]
        http = RawHttp(Path(cfg.get("raw_dir") or face.RAW_DIR), bool(cfg.get("offline")))
        res = asyncio.run(mod.handler(job["entidad"], http, cfg))
    except Exception as e:  # noqa: BLE001 - un pivote nunca tumba el job
        cob[label] = {"estado": "skipped", "motivo": f"error: {type(e).__name__}: {e}"[:200]}
        return []
    found = [r.to_dict() for r in (res or []) if getattr(r, "kind", "") != "error"]
    for r in found:
        r["entity_type"], r["entity"] = r["entity"]["type"], r["entity"]["value"]
    errors = [r.title for r in (res or []) if getattr(r, "kind", "") == "error"]
    if not found:
        cob[label] = {"estado": "skipped", "motivo": "; ".join(errors) or "sin resultados"}
        return []
    cob[label] = {"estado": "used", "hallazgos": len(found), "peticiones_red": http.requests,
                  "desde_crudo": http.from_raw}
    return found


def pivot_all(entity: Entity, config: dict[str, Any]) -> list[dict[str, Any]]:
    """Recorrido por niveles: entidades descubiertas por un pivote se pivotan hasta depth."""
    cfg = _cfg(config)
    out: list[dict[str, Any]] = []
    level, seen = [entity], {entity.key}
    while level:
        nxt: list[Entity] = []
        for ent in level:
            for job in enqueue_pivots(ent, cfg):
                for h in run_pivots(job):
                    out.append(h)
                    if h.get("kind") == "entity":
                        ne = Entity.maybe(E(h["entity_type"]), h["entity"],
                                          depth=ent.depth + 1, parent=ent.key, source=h["module"])
                        if ne and ne.key not in seen:
                            seen.add(ne.key)
                            nxt.append(ne)
        level = nxt
    return out


# ── enchufe con osint.face ─────────────────────────────────────────────
def saved_raws(crop: bytes) -> list[tuple[str, str]]:
    """Crudos de proveedor guardados para este recorte (por sha1), sin red."""
    h = hashlib.sha1(crop).hexdigest()
    out: list[tuple[str, str]] = []
    for idx in RAW_INDEX:
        try:
            entry = json.loads(idx.read_text(encoding="utf-8")).get(h) or {}
        except (OSError, ValueError):
            continue
        for prov, rel in entry.items():
            try:
                out.append((Path(rel).read_text(encoding="utf-8"), f"{prov}:{rel}"))
            except OSError:
                continue
        if out:
            break
    return out


def add_args(ap: Any) -> None:
    ap.add_argument("--depth", type=int, default=2,
                    help="profundidad de pivotes sobre el nombre candidato (defecto 2: automático; 0 = sin pivotes)")
    ap.add_argument("--budget", type=int, default=40, help="máximo de pivotes a ejecutar")
    ap.add_argument("--offline", action="store_true", help="pivotes solo desde datos/raw/")
    ap.add_argument("--requiere-figura-publica", action="store_true",
                    help="no pivotar un nombre salvo que sea figura pública verificable "
                         "(por defecto se pivota cualquier nombre candidato)")


def stage(res: dict[str, Any], args: Any) -> dict[str, Any]:
    """Nombre candidato y pivotes para el informe de osint.face. Nunca lanza."""
    if getattr(args, "depth", 2) <= 0:
        return {}
    cfg = _cfg({"depth": args.depth, "budget": args.budget, "offline": args.offline,
               "exigir_figura_publica": getattr(args, "requiere_figura_publica", False)})
    try:
        subj = next((f for f in res.get("caras", []) if f.get("sujeto")), None)
        crop = Path(subj["recorte"]).read_bytes() if subj else b""
        raws = saved_raws(crop) if crop else []
        cara_min = float(face.thresholds(getattr(args, "cfg", None))["cara_min"])
        cl_docs = [(f"<title>{escape(t)}</title>", p["source_page"])
                   for c in res.get("clusters", []) for p in c["paginas"]
                   if not (p.get("bloque") == "cara" and (p.get("bloqueado") or (
                       p.get("score_origen") is not None and p["score_origen"] < cara_min)))
                   for t in p["titulos"] or [""]]
        person = person_from_raws(raws + cl_docs, getattr(args, "cfg", None))
        if person is None:
            cfg["cobertura"]["persona"] = {"estado": "skipped", "motivo": "sin nombre candidato"}
            return {"persona": None, "pivotes": {"hallazgos": [], "cobertura": cfg["cobertura"]}}
        found = pivot_all(person, cfg)
    except Exception as e:  # noqa: BLE001
        cfg["cobertura"]["persona"] = {"estado": "skipped", "motivo": f"error: {type(e).__name__}: {e}"}
        return {"persona": None, "pivotes": {"hallazgos": [], "cobertura": cfg["cobertura"]}}
    used = sum(1 for c in cfg["cobertura"].values() if c["estado"] == "used")
    return {"persona": person.to_dict(),
            "pivotes": {"ejecutados": used, "hallazgos": found, "cobertura": cfg["cobertura"]}}
