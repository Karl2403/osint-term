"""Proveedor PimEyes: conducción con navegador headless y parseo puro.

Dos caminos distintos, no mezclados:

- Navegador (este módulo): Playwright síncrono en un hilo, chromium 1440x900, un solo UA.
  Necesita ``pip install -e .[face-browser] && playwright install chromium`` y una sesión
  guardada con ``--pimeyes-login`` (cookies en ``datos/pimeyes_sesion.json``, nunca en git).
  Cuenta gratuita: N coincidencias con miniatura pero ``bloqueado=True`` (sin dominio ni URL de
  origen). Cuenta con el desbloqueo de pago: dominio y URL de origen.
- API oficial (``PIMEYES_KEY``): no implementada. El esquema no es público y este repo no lo
  documenta; ``PIMEYES_KEY`` no altera el camino del navegador (ver docs/decisiones/0002).

Presupuesto: una búsqueda por recorte y ejecución, 60 s de reloj. Crudo en
``datos/raw/pimeyes_<sha1(recorte)>.html`` y, al lado, ``.json`` con el token ``faces``: si el
crudo existe se parsea sin navegar; si solo hay token, se reconsulta esa URL sin volver a subir.

Los selectores del DOM de PimEyes no están verificados contra una captura real de esta
máquina (Cloudflare pide captcha en la primera visita): el parser es heurístico y el fixture
``fixtures/raw_pimeyes.html`` se genera con ``python -m osint.face_pimeyes --capture <img>``.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from . import face
from .face import Match, Skipped

BASE = "https://pimeyes.com"
SEARCH_URL = BASE + "/en/search"
SESSION_FILE = Path("datos/pimeyes_sesion.json")
BUDGET_S = 60
LOGIN_WAIT_S = 600
VIEWPORT = {"width": 1440, "height": 900}
MSG_NAV = "sin navegador: pip install -e .[face-browser] && playwright install chromium"
MSG_SESION = "sin sesión de PimEyes (osint --pimeyes-login)"
MSG_CAPTCHA = "captcha o bloqueo (pimeyes)"
_URL_MARK = re.compile(r"<!--\s*osint:url=(\S+)\s*-->")
_CAPTCHA = re.compile(r"cf-challenge|challenge-platform|cf-turnstile|just a moment|captcha", re.IGNORECASE)
_LIMITE = re.compile(r"daily (search )?limit|search limit|limit(e)? diario", re.IGNORECASE)
_PCT = re.compile(r"(\d{1,3}(?:[.,]\d+)?)\s*%")
_CARD_ATTR = re.compile(r"result|match|card|item|face", re.IGNORECASE)
_SCORE_ATTR = re.compile(r"score|confidence|similar|percent", re.IGNORECASE)
_ANGLE_ATTR = re.compile(r"angle|pose|orientation", re.IGNORECASE)
_NOT_FACE = re.compile(r"logo|icon|sprite|favicon|\.svg(\?|$)", re.IGNORECASE)
_VOID = {"img", "br", "hr", "input", "meta", "link", "source", "area", "base", "col", "embed",
         "param", "track", "wbr"}


# ── parseo (puro) ──────────────────────────────────────────────────────
class _Node:
    __slots__ = ("attrs", "kids", "parent", "tag", "text")

    def __init__(self, tag: str, attrs: dict[str, str], parent: _Node | None) -> None:
        self.tag, self.attrs, self.parent = tag, attrs, parent
        self.kids: list[_Node] = []
        self.text: list[str] = []

    def walk(self) -> Any:
        yield self
        for k in self.kids:
            yield from k.walk()

    def all_text(self) -> str:
        return " ".join(w for n in self.walk() for w in " ".join(n.text).split())

    def label(self) -> str:
        a = self.attrs
        return " ".join((a.get("class", ""), a.get("id", ""), a.get("data-testid", "")))


class _Tree(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.root = _Node("root", {}, None)
        self.cur = self.root

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        node = _Node(tag, {k.lower(): v or "" for k, v in attrs}, self.cur)
        self.cur.kids.append(node)
        if tag not in _VOID:
            self.cur = node

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.cur.kids.append(_Node(tag, {k.lower(): v or "" for k, v in attrs}, self.cur))

    def handle_endtag(self, tag: str) -> None:
        n: _Node | None = self.cur
        while n is not None and n.tag != tag:
            n = n.parent
        if n is not None and n.parent is not None:
            self.cur = n.parent

    def handle_data(self, data: str) -> None:
        if self.cur.tag not in ("script", "style"):
            self.cur.text.append(data)


def _thumb(img: _Node) -> str:
    for k in ("src", "data-src", "data-original"):
        v = img.attrs.get(k, "").strip()
        if v.startswith("//"):
            v = "https:" + v
        if v.startswith("https://") and not _NOT_FACE.search(v):
            return v
    return ""


def _is_pimeyes(url: str) -> bool:
    h = (urlsplit(url).hostname or "").lower()
    return h == "pimeyes.com" or h.endswith(".pimeyes.com")


def _in_chrome(n: _Node) -> bool:
    while n.parent is not None:
        n = n.parent
        if n.tag in ("header", "nav", "footer"):
            return True
    return False


def _results_url(raw: str, root: _Node) -> str:
    m = _URL_MARK.search(raw)
    if m:
        return m.group(1)
    for n in root.walk():
        if n.tag == "link" and n.attrs.get("rel") == "canonical" and _is_pimeyes(n.attrs.get("href", "")):
            return n.attrs["href"]
        if n.tag == "meta" and n.attrs.get("property") == "og:url" and _is_pimeyes(n.attrs.get("content", "")):
            return n.attrs["content"]
    return SEARCH_URL


def _card_of(img: _Node, thumbs: set[int]) -> _Node:
    """Ancestro más alto que contiene solo esta miniatura (el hueco de la rejilla), con tope."""
    card, n = img, img.parent
    for _ in range(6):
        if n is None or n.tag in ("body", "html", "main", "root"):
            break
        if sum(1 for d in n.walk() if id(d) in thumbs) != 1:
            break
        card, n = n, n.parent
    return card


def parse_pimeyes(raw_html: str) -> list[Match]:
    """Matches de la página de resultados de PimEyes. Función pura: sin red ni navegador.

    Una tarjeta por miniatura https (fuera de cabecera/pie, sin logos ni iconos). De cada tarjeta:
    enlace externo (no pimeyes.com) → ``source_page`` y ``bloqueado=False``; sin él, o con el texto
    "Unlock access" en la página (paywall), ``bloqueado=True`` y ``source_page`` es la URL de
    resultados (``<!-- osint:url=… -->`` del volcado, canonical/og:url, o /en/search).
    ``score`` solo si la tarjeta lo trae en un nodo de puntuación; ``angulo`` solo si lo etiqueta.
    HTML vacío, captcha o sin miniaturas: ``[]``.
    """
    if not raw_html or not raw_html.strip():
        return []
    tree = _Tree()
    try:
        tree.feed(raw_html)
        tree.close()
    except Exception:  # noqa: BLE001, S110 - HTML roto: vale lo que se haya leído
        pass
    root = tree.root
    imgs = [n for n in root.walk() if n.tag == "img" and _thumb(n) and not _in_chrome(n)]
    if not imgs:
        return []
    thumbs = {id(n) for n in imgs}
    paywall = "unlock access" in raw_html.lower()
    results = _results_url(raw_html, root)
    out: list[Match] = []
    seen: set[str] = set()
    for img in imgs:
        src = _thumb(img)
        if src in seen:
            continue
        seen.add(src)
        card = _card_of(img, thumbs)
        link = next((a for a in card.walk() if a.tag == "a"
                     and a.attrs.get("href", "").startswith("https://")
                     and not _is_pimeyes(a.attrs["href"])), None)
        bloqueado = paywall or link is None
        score = next((float(m.group(1).replace(",", ".")) for n in card.walk()
                      if _SCORE_ATTR.search(n.label()) or n.attrs.get("data-score")
                      for m in [_PCT.search(n.all_text()) or re.search(r"(\d+(?:\.\d+)?)", n.attrs.get("data-score", ""))]
                      if m), None)
        angulo = next((n.all_text() or n.attrs.get("data-angle", "") for n in card.walk()
                       if _ANGLE_ATTR.search(n.label()) and (n.all_text() or n.attrs.get("data-angle"))), "")
        m = Match(provider="pimeyes", bloque="cara", match_url="", thumbnail_url=src,
                  source_page=results if bloqueado or link is None else link.attrs["href"],
                  score=score, title="" if bloqueado or link is None else (link.all_text() or img.attrs.get("alt", "")),
                  bloqueado=bloqueado)
        if angulo:
            m["angulo"] = angulo
        out.append(m)
    return out


# ── sesión y caché ─────────────────────────────────────────────────────
def load_cookies(path: Path | None = None) -> list[dict[str, Any]] | None:
    try:
        data = json.loads((path or SESSION_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, list) and data else None


def save_cookies(cookies: list[dict[str, Any]], path: Path | None = None) -> Path:
    p = path or SESSION_FILE
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(cookies, ensure_ascii=False), encoding="utf-8")
    os.chmod(p, 0o600)
    return p


def raw_paths(crop: bytes) -> tuple[Path, Path]:
    h = hashlib.sha1(crop).hexdigest()
    return face.RAW_DIR / f"pimeyes_{h}.html", face.RAW_DIR / f"pimeyes_{h}.json"


def _meta(p: Path) -> dict[str, Any]:
    try:
        d = json.loads(p.read_text(encoding="utf-8"))
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _write_raw(crop: bytes, html: str, url: str, sesion: bool) -> None:
    raw, meta = raw_paths(crop)
    try:
        raw.parent.mkdir(parents=True, exist_ok=True)
        raw.write_text(f"<!-- osint:url={url} -->\n{html}", encoding="utf-8")
        faces = parse_qs(urlsplit(url).query).get("faces", [""])[0]
        meta.write_text(json.dumps({"faces_url": url if faces else "", "faces": faces,
                                    "sesion": sesion}), encoding="utf-8")
    except OSError:
        pass


# ── conducción del navegador ───────────────────────────────────────────
def _import_playwright() -> Any:
    from playwright.sync_api import sync_playwright
    return sync_playwright


def _accept_terms(page: Any) -> None:
    for sel in ("button:has-text('Accept')", "button:has-text('I agree')", "button:has-text('Agree')"):
        try:
            loc = page.locator(sel).first
            if loc.is_visible(timeout=1500):
                loc.click(timeout=2000)
        except Exception:  # noqa: BLE001, S112 - el banner puede no existir
            continue


def _drive(crop: bytes, cookies: list[dict[str, Any]] | None, faces_url: str) -> tuple[str, str]:
    """Sube el recorte (o reconsulta ``faces_url``) y devuelve (html, url final). Cierra siempre."""
    sync_playwright = _import_playwright()
    t0 = time.monotonic()

    def left_ms(cap: float = BUDGET_S) -> int:
        return max(1000, int((min(cap, BUDGET_S - (time.monotonic() - t0))) * 1000))

    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True)
        try:
            ctx = browser.new_context(viewport=VIEWPORT, user_agent=face.UA)
            if cookies:
                ctx.add_cookies(cookies)
            page = ctx.new_page()
            page.set_default_timeout(left_ms())
            if faces_url:
                page.goto(faces_url, wait_until="domcontentloaded")
            else:
                page.goto(BASE + "/en", wait_until="domcontentloaded")
                _accept_terms(page)
                page.set_input_files("input[type=file]", {"name": "recorte.jpg",
                                                         "mimeType": "image/jpeg", "buffer": crop})
                page.wait_for_url(re.compile(r"/search/[^/?#]+.*faces="), timeout=left_ms())
            page.wait_for_function(
                "() => /best match|captcha|just a moment|daily limit|no results/i"
                ".test(document.title + ' ' + document.body.innerText)", timeout=left_ms())
            try:
                page.wait_for_load_state("networkidle", timeout=left_ms(8))
            except Exception:  # noqa: BLE001, S110 - la red nunca se queda quieta del todo
                pass
            return page.content(), page.url
        finally:
            browser.close()


def _run_in_thread(fn: Any, *a: Any) -> Any:
    """Playwright síncrono no admite un bucle asyncio en el hilo actual: hilo propio."""
    ex = ThreadPoolExecutor(max_workers=1)
    try:
        return ex.submit(fn, *a).result(timeout=BUDGET_S + 15)
    except FutureTimeout:
        raise Skipped(f"tiempo agotado ({BUDGET_S} s) en pimeyes") from None
    finally:
        ex.shutdown(wait=False, cancel_futures=True)


def pimeyes(crop_bytes: bytes, full_bytes: bytes) -> list[Match]:
    """Búsqueda facial en PimEyes. Caché por sha1 → token ``faces`` → subida, en ese orden.

    Skipped: sin playwright, sin sesión guardada, captcha/bloqueo, límite diario, tiempo agotado.
    Paywall no es Skipped: devuelve los matches con ``bloqueado=True``.
    """
    raw, meta = raw_paths(crop_bytes)
    info = _meta(meta)
    cookies = load_cookies()
    if raw.is_file() and (info.get("sesion") or not cookies):
        return parse_pimeyes(raw.read_text(encoding="utf-8", errors="replace"))
    try:
        _import_playwright()
    except ImportError:
        raise Skipped(MSG_NAV) from None
    if not cookies:
        raise Skipped(MSG_SESION)
    try:
        html, url = _run_in_thread(_drive, crop_bytes, cookies, info.get("faces_url", ""))
    except Skipped:
        raise
    except Exception as e:
        name = type(e).__name__
        if "Executable doesn't exist" in str(e) or "playwright install" in str(e):
            raise Skipped(MSG_NAV) from None
        if name == "TimeoutError":
            raise Skipped(f"tiempo agotado ({BUDGET_S} s) en pimeyes") from None
        raise
    _write_raw(crop_bytes, html, url, True)
    out = parse_pimeyes(f"<!-- osint:url={url} -->\n{html}")
    if not out:
        if _CAPTCHA.search(html[:60000]):
            raise Skipped(MSG_CAPTCHA)
        if _LIMITE.search(html[:60000]):
            raise Skipped("límite diario de búsquedas gratis (pimeyes)")
    return out


def login() -> int:
    """Navegador visible: espera a que el usuario entre a mano y guarda las cookies."""
    try:
        sync_playwright = _import_playwright()
    except ImportError:
        print(MSG_NAV, file=sys.stderr)
        return 1
    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=False)
        try:
            ctx = browser.new_context(viewport=VIEWPORT, user_agent=face.UA)
            page = ctx.new_page()
            page.goto(BASE + "/en", wait_until="domcontentloaded")
            print("Entra en PimEyes en la ventana abierta; la sesión se guarda sola.", file=sys.stderr)
            fin = time.monotonic() + LOGIN_WAIT_S
            while time.monotonic() < fin:
                try:
                    hay = page.locator("text=/log ?out|sign ?out|my account/i").count() > 0
                except Exception:  # noqa: BLE001 - navegación a medias o ventana cerrada
                    hay = False
                    if page.is_closed():
                        break
                if hay:
                    p = save_cookies(ctx.cookies())
                    print(f"sesión guardada en {p}", file=sys.stderr)
                    return 0
                time.sleep(2)
            print("no se detectó sesión antes de agotar el tiempo", file=sys.stderr)
            return 1
        finally:
            browser.close()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="osint.face_pimeyes")
    ap.add_argument("--capture", metavar="IMAGEN", help="busca la imagen y guarda el HTML crudo")
    ap.add_argument("--out", default="fixtures/raw_pimeyes.html")
    ap.add_argument("--login", action="store_true")
    ap.add_argument("--parse", metavar="HTML", help="parsea un crudo y muestra los matches")
    a = ap.parse_args(argv)
    if a.login:
        return login()
    if a.parse:
        ms = parse_pimeyes(Path(a.parse).read_text(encoding="utf-8"))
        print(json.dumps(ms, ensure_ascii=False, indent=2))
        return 0
    if not a.capture:
        ap.error("pide --capture, --parse o --login")
    crop = Path(a.capture).read_bytes()
    try:
        ms = pimeyes(crop, crop)
    except Skipped as e:
        print(f"skipped: {e}", file=sys.stderr)
        return 1
    raw, _ = raw_paths(crop)
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(raw.read_text(encoding="utf-8"), encoding="utf-8")
    print(f"{len(ms)} coincidencias; crudo en {a.out}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
