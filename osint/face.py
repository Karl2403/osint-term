"""Caras: detección y recorte (etapa 1) y motor de resultados (etapa 2).

Uso: python -m osint.face <imagen> --out salida/ [--providers a,b]

El motor (Match, Provider, fetch, consensus, cobertura) es agnóstico al proveedor.
Proveedor facial implementado: PimEyes (navegador, ver face_pimeyes). Un nombre no registrado
en PROVIDERS (o facecheck/lenso, sin cliente) queda en la cobertura como ``skipped`` y el job
termina en ``partial``.
"""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import html
import json
import os
import re
import sys
import time
from collections.abc import Callable, Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol, TypedDict
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import cv2
import httpx
import numpy as np

MIN_SIDE = 128          # lado mínimo (px) para considerar una cara utilizable
SHARP_REF = 100.0       # varianza del laplaciano a partir de la cual la nitidez satura
MARGIN = 0.25
CROP_SIZE = 512
JPEG_QUALITY = 95

_CASCADE = Path(cv2.data.haarcascades) / "haarcascade_frontalface_default.xml"  # type: ignore[attr-defined]


def _load(path: str | Path) -> np.ndarray:
    img = cv2.imread(str(path), cv2.IMREAD_COLOR)
    if img is None:
        raise ValueError(f"no se puede leer la imagen: {path}")
    return img


def _sharpness(gray: np.ndarray) -> float:
    return float(cv2.Laplacian(gray, cv2.CV_64F).var())


def detect_faces(path: str | Path) -> list[dict[str, Any]]:
    """Caras frontales: [{bbox: [x, y, w, h], lado, nitidez}]."""
    img = _load(path)
    gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
    cascade = cv2.CascadeClassifier(str(_CASCADE))
    rects = cascade.detectMultiScale(gray, scaleFactor=1.1, minNeighbors=6, minSize=(24, 24))
    faces = []
    for x, y, w, h in (rects if len(rects) else []):
        crop = gray[y:y + h, x:x + w]
        faces.append({
            "bbox": [int(x), int(y), int(w), int(h)],
            "lado": int(min(w, h)),
            "nitidez": round(_sharpness(crop), 2),
        })
    return faces


def quality_score(face: dict[str, Any]) -> float:
    """0-100: mitad tamaño (satura en MIN_SIDE), mitad nitidez. Bajo umbral, penalización fuerte."""
    lado = float(face["lado"])
    size = min(lado / MIN_SIDE, 1.0)
    sharp = min(float(face["nitidez"]) / SHARP_REF, 1.0)
    score = 50 * size + 50 * sharp
    if lado < MIN_SIDE:
        score *= 0.5
    return round(score, 1)


def usable(face: dict[str, Any]) -> bool:
    return face["lado"] >= MIN_SIDE and face["nitidez"] >= SHARP_REF * 0.2


def crop_face(path: str | Path, bbox: list[int], out_path: str | Path) -> Path:
    """Recorta con margen del 25 %, escala a 512x512 y guarda en JPEG 95."""
    img = _load(path)
    H, W = img.shape[:2]
    x, y, w, h = bbox
    mx, my = int(w * MARGIN), int(h * MARGIN)
    x0, y0 = max(x - mx, 0), max(y - my, 0)
    x1, y1 = min(x + w + mx, W), min(y + h + my, H)
    crop = cv2.resize(img[y0:y1, x0:x1], (CROP_SIZE, CROP_SIZE), interpolation=cv2.INTER_CUBIC)
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    if not cv2.imwrite(str(out), crop, [cv2.IMWRITE_JPEG_QUALITY, JPEG_QUALITY]):
        raise OSError(f"no se pudo escribir {out}")
    return out


def run(path: str | Path, out_dir: str | Path) -> dict[str, Any]:
    faces = detect_faces(path)
    for f in faces:
        f["calidad"] = quality_score(f)
        f["utilizable"] = usable(f)
    faces.sort(key=lambda f: f["calidad"], reverse=True)
    stem = Path(path).stem
    for i, f in enumerate(faces):
        f["sujeto"] = i == 0
        f["recorte"] = str(crop_face(path, f["bbox"], Path(out_dir) / f"{stem}_cara{i + 1}.jpg"))
    return {"imagen": str(path), "caras": faces}


# ── etapa 2: motor de resultados ───────────────────────────────────────
UA = ("Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0")
RAW_DIR = Path("datos/raw")
RETRY_STATUS = {429, 500, 502, 503, 504}
MAX_TRIES = 3
TRACKING = ("utm_", "fbclid", "gclid", "yclid", "mc_", "ref_src")
PHASH_DIST = 6
BLOQUES = ("sitios", "cara", "similares", "entidad")    # orden de prioridad en el informe


def _rank(bloque: str) -> int:
    return BLOQUES.index(bloque) if bloque in BLOQUES else len(BLOQUES)


class Match(TypedDict, total=False):
    provider: str
    match_url: str
    source_page: str
    thumbnail_url: str
    score: float | None
    title: str
    retrieved_at: str
    thumbnail_phash: str        # opcional: hex de 64 bits, si el proveedor trae la miniatura
    bloque: str                 # sitios | cara | similares (si falta) | entidad
    bloqueado: bool             # el origen existe pero no se pudo leer (paywall / sin sesión de pago)
    angulo: str                 # etiqueta de ángulo del rostro, si el proveedor la da


class Provider(Protocol):
    name: str

    def search(self, crop: bytes, full: bytes) -> list[Match]: ...


class Skipped(Exception):
    """El proveedor no se pudo usar; el mensaje es el motivo que va a la cobertura."""


PROVIDERS: dict[str, Provider] = {}


def register(p: Provider) -> Provider:
    PROVIDERS[p.name] = p
    return p


def now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def fetch(url: str, *, client: httpx.Client | None = None, raw_dir: Path | None = None,
          sleep: Callable[[float], None] = time.sleep, **kw: Any) -> tuple[int, str]:
    """GET (o POST si se pasa data/files). Reintenta solo 429 y 5xx; un único UA, sin rotación.

    Devuelve (status, cuerpo). status 0 = error de red. 403 y CAPTCHA no se reintentan.
    El cuerpo crudo se guarda en <raw_dir>/<sha1(url)>.html.
    """
    method = "POST" if ("data" in kw or "files" in kw) else "GET"
    own = client is None
    c = client or httpx.Client(timeout=20, follow_redirects=True, headers={"User-Agent": UA})
    status, text = 0, ""
    try:
        for attempt in range(MAX_TRIES):
            try:
                r = c.request(method, url, **kw)
            except httpx.HTTPError as e:
                return 0, f"{type(e).__name__}: {e}"
            status, text = r.status_code, r.text
            if status not in RETRY_STATUS or attempt == MAX_TRIES - 1:
                break
            ra = r.headers.get("retry-after", "")
            sleep(min(float(ra), 30.0) if ra.isdigit() else 2.0 * 2 ** attempt)
    finally:
        if own:
            c.close()
    d = raw_dir or RAW_DIR
    try:
        d.mkdir(parents=True, exist_ok=True)
        (d / f"{hashlib.sha1(url.encode()).hexdigest()}.html").write_text(text, encoding="utf-8")
    except OSError:
        pass
    return status, text


def looks_like_captcha(status: int, text: str) -> bool:
    t = text[:20000].lower()
    return status == 403 or "captcha" in t or "are you a robot" in t


def check_fetch(status: int, text: str) -> None:
    """Convierte un fetch fallido en Skipped con motivo legible."""
    if status == 0:
        raise Skipped(f"red: {text}")
    if looks_like_captcha(status, text):
        raise Skipped(f"captcha o bloqueo (http {status})")
    if status >= 400:
        raise Skipped(f"http {status}")


# ── consenso ───────────────────────────────────────────────────────────
def canonical_url(url: str) -> str:
    try:
        u = urlsplit(url.strip())
    except ValueError:
        return url.strip()
    host = (u.hostname or "").lower().removeprefix("www.").removeprefix("m.")
    q = sorted((k, v) for k, v in parse_qsl(u.query, keep_blank_values=True)
               if not k.lower().startswith(TRACKING))
    path = u.path.rstrip("/") or "/"
    return urlunsplit(("https", host, path, urlencode(q), ""))


def domain(url: str) -> str:
    return urlsplit(canonical_url(url)).netloc


def phash(image_bytes: bytes) -> str | None:
    """pHash DCT de 64 bits en hex, o None si no es una imagen."""
    arr = cv2.imdecode(np.frombuffer(image_bytes, np.uint8), cv2.IMREAD_GRAYSCALE)
    if arr is None:
        return None
    small = cv2.resize(arr, (32, 32), interpolation=cv2.INTER_AREA).astype(np.float32)
    low = cv2.dct(small)[:8, :8]
    bits = (low > np.median(low[1:].ravel() if low.size > 1 else low)).ravel()
    return f"{int(''.join('1' if b else '0' for b in bits), 2):016x}"


def dhash(image_bytes: bytes) -> str | None:
    """dHash de 64 bits en hex (9x8, gradiente horizontal), o None si no es una imagen."""
    arr = cv2.imdecode(np.frombuffer(image_bytes, np.uint8), cv2.IMREAD_GRAYSCALE)
    if arr is None:
        return None
    small = cv2.resize(arr, (9, 8), interpolation=cv2.INTER_AREA)
    bits = (small[:, 1:] > small[:, :-1]).ravel()
    return f"{int(''.join('1' if b else '0' for b in bits), 2):016x}"


def hamming(a: str, b: str) -> int:
    return (int(a, 16) ^ int(b, 16)).bit_count()


def norm_score(score: float | None) -> float:
    if score is None:
        return 50.0
    s = float(score)
    if 0 <= s <= 1:
        s *= 100
    return round(max(0.0, min(s, 100.0)), 1)


def thresholds(cfg: dict[str, Any] | None = None) -> dict[str, Any]:
    """Umbrales del consenso: ``config.DEFAULTS['face']`` sobre-escrito por ``cfg['face']``."""
    from .core.config import DEFAULTS
    return {**DEFAULTS["face"], **((cfg or {}).get("face") or {})}


def band(score: float, cfg: dict[str, Any] | None = None) -> str:
    t = thresholds(cfg)
    return "alta" if score >= t["banda_alta"] else "media" if score >= t["banda_media"] else "baja"


def dedupe(matches: Iterable[Match]) -> list[dict[str, Any]]:
    """Colapsa por URL canónica, o por pHash cercano dentro del mismo dominio."""
    out: list[dict[str, Any]] = []
    for m in matches:
        url = m.get("source_page") or m.get("match_url") or ""
        if not url:
            continue
        key, dom, ph = canonical_url(url), domain(url), m.get("thumbnail_phash")
        s = norm_score(m.get("score"))
        hit = next((e for e in out if e["url"] == key or (
            ph and e["phash"] and e["dominio"] == dom and hamming(ph, e["phash"]) <= PHASH_DIST)),
            None)
        if hit is None:
            out.append({"url": key, "dominio": dom, "phash": ph, "score": s,
                        "proveedores": {m.get("provider", "?")}, "matches": [m]})
        else:
            hit["proveedores"].add(m.get("provider", "?"))
            hit["score"] = max(hit["score"], s)
            hit["matches"].append(m)
    return out


def consensus(matches: Iterable[Match], cfg: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """Clústeres por dominio; dentro, páginas de origen.

    Banda alta con ``consenso_min_proveedores`` o más proveedores (config ``face``), o con una
    página ``bloque == "cara"`` legible (no bloqueada) con score ≥ ``cara_min``; "media" si la cara
    legible no trae score; baja si no. Un match sin ``bloque`` cuenta como "similares".
    El ``bloque`` del clúster es el mejor de sus páginas: sitios > cara > similares > entidad.
    """
    t = thresholds(cfg)
    minimo, cara_min = int(t["consenso_min_proveedores"]), float(t["cara_min"])
    clusters: dict[str, dict[str, Any]] = {}
    for e in dedupe(matches):
        c = clusters.setdefault(e["dominio"], {"dominio": e["dominio"], "proveedores": set(),
                                               "score": 0.0, "paginas": []})
        c["proveedores"] |= e["proveedores"]
        c["score"] = max(c["score"], e["score"])
        ms = e["matches"]
        raws = [norm_score(m["score"]) for m in ms if m.get("score") is not None]
        c["paginas"].append({
            "source_page": e["url"], "score": e["score"], "banda_score": band(e["score"], cfg),
            "score_origen": max(raws) if raws else None,
            "bloque": min((m.get("bloque") or "similares" for m in ms), key=_rank),
            "bloqueado": all(bool(m.get("bloqueado")) for m in ms),
            "n_matches": len(ms),
            "miniaturas": sorted({m["thumbnail_url"] for m in ms if m.get("thumbnail_url")}),
            "angulos": sorted({m["angulo"] for m in ms if m.get("angulo")}),
            "proveedores": sorted(e["proveedores"]),
            "titulos": sorted({m.get("title", "") for m in ms} - {""}),
            "match_urls": sorted({m["match_url"] for m in ms if m.get("match_url")}),
        })
    res = []
    for c in clusters.values():
        c["proveedores"] = sorted(c["proveedores"])
        pgs = c["paginas"]
        cara_ok = any(p["bloque"] == "cara" and not p["bloqueado"]
                      and p["score_origen"] is not None and p["score_origen"] >= cara_min for p in pgs)
        cara_sin_score = any(p["bloque"] == "cara" and not p["bloqueado"] and p["score_origen"] is None
                             for p in pgs)
        c["banda"] = ("alta" if len(c["proveedores"]) >= minimo or cara_ok
                      else "media" if cara_sin_score else "baja")
        c["bloque"] = min((p["bloque"] for p in pgs), key=_rank)
        pgs.sort(key=lambda p: p["score"], reverse=True)
        res.append(c)
    res.sort(key=lambda c: (_rank(c["bloque"]), ("alta", "media", "baja").index(c["banda"]), -c["score"]))
    return res


# ── proveedor: yandex ──────────────────────────────────────────────────
YANDEX_URL = "https://yandex.com/images/search"
YANDEX_FIXTURE = Path("datos/raw/ultimo_yandex.html")


_YANDEX_STATE = re.compile(r'<div class="Root" id="ImagesApp-[^"]*" data-state="([^"]*)"')


def parse_yandex(raw_text: str) -> list[Match]:
    """Extrae matches de la respuesta de Yandex. Función pura, sin red.

    Los resultados van en el JSON del atributo data-state del bloque ImagesApp:
    initialState.cbirSites.sites[] = {title, url, domain, thumb.url, originalImage.url}.
    Yandex no da puntuación: score = None.
    """
    m = _YANDEX_STATE.search(raw_text)
    if not m:
        return []
    try:
        state = json.loads(html.unescape(m.group(1)))
    except ValueError:
        return []
    sites = ((state.get("initialState") or {}).get("cbirSites") or {}).get("sites") or []
    out: list[Match] = []
    for s in sites:
        page = s.get("url") or ""
        if not page:
            continue
        thumb = (s.get("thumb") or {}).get("url") or ""
        if thumb.startswith("//"):
            thumb = "https:" + thumb
        out.append(Match(provider="yandex", bloque="sitios", match_url=(s.get("originalImage") or {}).get("url") or "",
                         source_page=page, thumbnail_url=thumb, score=None,
                         title=s.get("title") or ""))
    return out


def find_cbir_id(text: str) -> str | None:
    """cbirId del JSON de subida, esté donde esté (Yandex ha movido el bloque antes)."""
    try:
        node: Any = json.loads(text)
    except ValueError:
        m = re.search(r'"?cbir_?[iI]d"?\s*[:=]\s*"([^"]+)"', text)
        return m.group(1) if m else None
    stack = [node]
    while stack:
        cur = stack.pop()
        if isinstance(cur, dict):
            v = cur.get("cbirId") or cur.get("cbir_id")
            if isinstance(v, str) and v:
                return v
            stack.extend(cur.values())
        elif isinstance(cur, list):
            stack.extend(cur)
    return None


def _dump_fallo(status: int, text: str) -> Path | None:
    """Guarda el cuerpo que no se pudo interpretar (el crudo normal se pisa en cada petición)."""
    d = RAW_DIR / f"yandex_subida_fallo_{status}_{time.strftime('%Y%m%d-%H%M%S')}.txt"
    try:
        d.parent.mkdir(parents=True, exist_ok=True)
        d.write_text(text, encoding="utf-8")
    except OSError:
        return None
    return d


def yandex(crop_bytes: bytes, full_bytes: bytes) -> list[Match]:
    """POST a Yandex con el recorte, guarda el crudo en datos/raw/ y devuelve parse_yandex(crudo).

    Dos pasos, como su web: el POST (rpt/format en la URL) devuelve un cbirId en JSON;
    el GET con cbir_page=sites devuelve el HTML de resultados, que es lo que se parsea.
    La subida falla de forma intermitente: se reintenta una vez y, si sigue sin cbirId, el cuerpo
    se vuelca a datos/raw/yandex_subida_fallo_* y el motivo lleva el código HTTP.
    """
    req = json.dumps({"blocks": [{"block": "b-page_type_search-by-image__link"}]})
    up = f"{YANDEX_URL}?{urlencode({'rpt': 'imageview', 'format': 'json', 'request': req})}"
    cbir_id = None
    for intento in range(2):
        status, text = fetch(up, files={"upfile": ("blob", crop_bytes, "image/jpeg")})
        check_fetch(status, text)
        cbir_id = find_cbir_id(text)
        if cbir_id:
            break
        if intento == 0:
            time.sleep(2.0)
    if not cbir_id:
        f = _dump_fallo(status, text)
        raise Skipped(f"subida sin cbirId (http {status}, {len(text)} bytes"
                      + (f", cuerpo en {f}" if f else "") + ")")
    status, text = fetch(f"{YANDEX_URL}?{urlencode({'rpt': 'imageview', 'cbir_id': cbir_id, 'cbir_page': 'sites'})}")
    try:
        YANDEX_FIXTURE.parent.mkdir(parents=True, exist_ok=True)
        YANDEX_FIXTURE.write_text(text, encoding="utf-8")
    except OSError:
        pass
    check_fetch(status, text)
    return parse_yandex(text)


# ── proveedor: tineye ──────────────────────────────────────────────────
TINEYE_URL = "https://tineye.com/api/v1/result_json/?sort=score&order=desc"
TINEYE_FIXTURE = Path("datos/raw/ultimo_tineye.json")


def parse_tineye(raw_text: str) -> list[Match]:
    """Extrae matches de la respuesta JSON de TinEye. Función pura, sin red.

    matches[] = {image_url (miniatura), score, domain, backlinks[] = {url (imagen), backlink (página),
    image_name}}. Un Match por backlink.
    """
    try:
        data = json.loads(raw_text)
    except ValueError:
        return []
    out: list[Match] = []
    for mt in (data.get("matches") or []) if isinstance(data, dict) else []:
        for bl in mt.get("backlinks") or []:
            page = bl.get("backlink") or ""
            if not page:
                continue
            out.append(Match(provider="tineye", bloque="sitios", match_url=bl.get("url") or "", source_page=page,
                             thumbnail_url=mt.get("image_url") or "", score=mt.get("score"),
                             title=bl.get("image_name") or mt.get("domain") or ""))
    return out


def tineye(crop_bytes: bytes, full_bytes: bytes) -> list[Match]:
    """POST multipart del recorte a la API de la web de TinEye; un paso, la respuesta ya es JSON."""
    status, text = fetch(TINEYE_URL, files={"image": ("blob.jpg", crop_bytes, "image/jpeg")})
    try:
        TINEYE_FIXTURE.parent.mkdir(parents=True, exist_ok=True)
        TINEYE_FIXTURE.write_text(text, encoding="utf-8")
    except OSError:
        pass
    check_fetch(status, text)
    return parse_tineye(text)


# ── etapa 3: proveedores con key (.env) ────────────────────────────────
ENV_FILE = Path(".env")


def env_key(name: str, env_file: Path | None = None) -> str:
    """Valor de ``name`` en el entorno o, si no está, en .env (KEY=valor). Vacío si no existe."""
    if os.environ.get(name):
        return os.environ[name].strip()
    try:
        lines = (env_file or ENV_FILE).read_text(encoding="utf-8").splitlines()
    except OSError:
        return ""
    for ln in lines:
        k, sep, v = ln.strip().removeprefix("export ").partition("=")
        if sep and k.strip() == name:
            return v.strip().strip("'\"")
    return ""


def require_key(name: str) -> str:
    key = env_key(name)
    if not key:
        raise Skipped("sin key")
    return key


BING_URL = "https://api.bing.microsoft.com/v7.0/images/visualsearch"


def parse_bing(raw_text: str) -> list[Match]:
    """Matches de la respuesta JSON de Bing Visual Search API. Función pura, sin red.

    tags[].actions[] con actionType == "PagesIncluding" → data.value[] =
    {hostPageUrl, contentUrl, thumbnailUrl, name}. Sin puntuación: score = None.
    """
    try:
        data = json.loads(raw_text)
    except ValueError:
        return []
    out: list[Match] = []
    for tag in (data.get("tags") or []) if isinstance(data, dict) else []:
        for act in tag.get("actions") or []:
            if act.get("actionType") != "PagesIncluding":
                continue
            for v in (act.get("data") or {}).get("value") or []:
                page = v.get("hostPageUrl") or ""
                if page:
                    out.append(Match(provider="bing", bloque="sitios", match_url=v.get("contentUrl") or "",
                                     source_page=page, thumbnail_url=v.get("thumbnailUrl") or "",
                                     score=None, title=v.get("name") or ""))
    return out


def bing(crop_bytes: bytes, full_bytes: bytes) -> list[Match]:
    """Bing Visual Search API con BING_KEY (cabecera Ocp-Apim-Subscription-Key)."""
    key = require_key("BING_KEY")
    status, text = fetch(BING_URL, headers={"Ocp-Apim-Subscription-Key": key},
                         files={"image": ("blob.jpg", crop_bytes, "image/jpeg")})
    check_fetch(status, text)
    return parse_bing(text)


def google_lens(crop_bytes: bytes, full_bytes: bytes) -> list[Match]:
    """Google Lens vía SerpAPI con SERPAPI_KEY.

    El motor google_lens de SerpAPI solo acepta la URL pública de una imagen, no una subida,
    y el motor recibe bytes: con key queda skipped con ese motivo hasta que haya URL.
    """
    require_key("SERPAPI_KEY")
    raise Skipped("serpapi google_lens necesita una URL pública de la imagen, no admite subida")


def _sin_cliente(env: str) -> Callable[[bytes, bytes], list[Match]]:
    """Hueco para un buscador de reconocimiento facial: sin key → "sin key"; con key, sin cliente."""
    def search(crop_bytes: bytes, full_bytes: bytes) -> list[Match]:
        require_key(env)
        raise Skipped("reconocimiento facial: sin cliente implementado")
    return search


class _FnProvider:
    def __init__(self, name: str, fn: Callable[[bytes, bytes], list[Match]]) -> None:
        self.name, self.search = name, fn


PROVIDERS["yandex"] = _FnProvider("yandex", yandex)
PROVIDERS["tineye"] = _FnProvider("tineye", tineye)
PROVIDERS["bing"] = _FnProvider("bing", bing)
PROVIDERS["google_lens"] = _FnProvider("google_lens", google_lens)


# ── etapa 3: PimEyes (navegador headless; la lógica vive en face_pimeyes) ──
def parse_pimeyes(raw_html: str) -> list[Match]:
    """Matches del HTML de resultados de PimEyes. Función pura; ver ``face_pimeyes.parse_pimeyes``."""
    from . import face_pimeyes
    return face_pimeyes.parse_pimeyes(raw_html)


def pimeyes(crop_bytes: bytes, full_bytes: bytes) -> list[Match]:
    """Búsqueda facial en PimEyes con navegador headless; ver ``face_pimeyes.pimeyes``."""
    from . import face_pimeyes
    return face_pimeyes.pimeyes(crop_bytes, full_bytes)


PROVIDERS["pimeyes"] = _FnProvider("pimeyes", pimeyes)
for _n, _env in (("facecheck", "FACECHECK_KEY"), ("lenso", "LENSO_KEY")):
    PROVIDERS[_n] = _FnProvider(_n, _sin_cliente(_env))


# ── cobertura y job ────────────────────────────────────────────────────
def search(crop: bytes, full: bytes, names: Iterable[str],
           cfg: dict[str, Any] | None = None) -> dict[str, Any]:
    """Ejecuta los proveedores pedidos. Nunca lanza: cada fallo es un ``skipped`` con motivo."""
    cobertura: dict[str, dict[str, Any]] = {}
    matches: list[Match] = []
    # ``python -m osint.face`` ejecuta este fichero como ``__main__`` y los proveedores importan
    # ``osint.face``: son dos módulos con dos clases ``Skipped`` distintas. Se atrapan las dos,
    # tal como las publica sys.modules, en vez de comparar nombres de clase.
    skipped_cls: tuple[type[BaseException], ...] = tuple({c for mod in ("osint.face", "__main__")
                         if isinstance(c := getattr(sys.modules.get(mod), "Skipped", None), type)}
                        | {Skipped})
    for name in names:
        p = PROVIDERS.get(name)
        if p is None:
            cobertura[name] = {"estado": "skipped", "motivo": "proveedor no disponible"}
            continue
        try:
            got = p.search(crop, full)
        except skipped_cls as e:
            cobertura[name] = {"estado": "skipped", "motivo": str(e)}
            continue
        except Exception as e:  # noqa: BLE001 - un proveedor nunca tumba el job
            cobertura[name] = {"estado": "skipped", "motivo": f"error: {type(e).__name__}: {e}"}
            continue
        for m in got:
            m.setdefault("provider", name)
            m.setdefault("retrieved_at", now_iso())
        matches.extend(got)
        cobertura[name] = {"estado": "used", "coincidencias": len(got)}
        if got and any(m.get("bloqueado") for m in got):
            cobertura[name]["motivo"] = "sin sesión: orígenes bloqueados"
    skipped = any(c["estado"] == "skipped" or c.get("motivo") for c in cobertura.values())
    return {"estado": "partial" if skipped else "ok", "cobertura": cobertura,
            "clusters": consensus(matches, cfg)}


def manual_links(path: str | Path) -> list[dict[str, str]]:
    """Enlaces de búsqueda inversa con la imagen completa, del módulo media.reverse."""
    try:
        from .core.models import E, Entity
        from .modules.media import reverse
        res = asyncio.run(reverse.run(Entity(E.IMAGE, str(path)), None, None))
    except Exception:  # noqa: BLE001
        return []
    return [{"titulo": r.title, "url": r.source or ""} for r in res]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="osint.face", description="Detección y recorte de caras")
    ap.add_argument("imagen", nargs="?")
    ap.add_argument("--out", default="salida/")
    ap.add_argument("--pimeyes-login", action="store_true",
                    help="abre el navegador visible para entrar en PimEyes y guarda la sesión")
    ap.add_argument("--providers", default="", help="lista separada por comas")
    from . import face_pivot
    face_pivot.add_args(ap)
    args = ap.parse_args(argv)
    if args.pimeyes_login:
        from . import face_pimeyes
        return face_pimeyes.login()
    if not args.imagen:
        ap.error("falta la imagen")
    try:
        res = run(args.imagen, args.out)
        full = Path(args.imagen).read_bytes()
    except (ValueError, OSError) as e:
        print(json.dumps({"error": str(e)}, ensure_ascii=False), file=sys.stderr)
        return 1
    names = [n.strip() for n in args.providers.split(",") if n.strip()]
    if names == ["all"]:
        names = list(PROVIDERS)
    if names:
        subj = next((f for f in res["caras"] if f["sujeto"]), None)
        crop = Path(subj["recorte"]).read_bytes() if subj else b""
        res.update(search(crop, full, names))
    else:
        res.update({"estado": "ok", "cobertura": {}, "clusters": []})
    res["busqueda_inversa_manual"] = manual_links(args.imagen)
    res.update(face_pivot.stage(res, args))
    Path(args.out).mkdir(parents=True, exist_ok=True)
    informe = Path(args.out) / "informe.json"
    informe.write_text(json.dumps(res, ensure_ascii=False, indent=2), encoding="utf-8")
    res["informe"] = str(informe)
    print(json.dumps(res, ensure_ascii=False, indent=2))
    if res["cobertura"]:
        print(coverage_table(res["cobertura"], res["estado"]), file=sys.stderr)
    return 0


def coverage_table(cobertura: dict[str, dict[str, Any]], estado: str) -> str:
    w = max(len("proveedor"), *(len(n) for n in cobertura))
    rows = [f"{'proveedor':<{w}}  {'estado':<7}  detalle", f"{'-' * w}  -------  -------"]
    for n, c in cobertura.items():
        det = (f"{c['coincidencias']} coincidencias, {c['motivo']}" if c["estado"] == "used" and c.get("motivo")
               else c.get("motivo") or f"{c.get('coincidencias', 0)} coincidencias")
        rows.append(f"{n:<{w}}  {c['estado']:<7}  {det}")
    rows.append(f"job: {estado}")
    return "\n".join(rows)

if __name__ == "__main__":
    raise SystemExit(main())
