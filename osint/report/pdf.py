"""HTML del informe → PDF A4. Cadena: Chromium (Playwright), WeasyPrint, wkhtmltopdf.

build_pdf() devuelve la ruta del PDF, o una cadena "skipped: <motivo>" si ningún backend
pudo generarlo. Nunca lanza: el .html ya existe y el job no debe caer por el PDF.
"""
from __future__ import annotations

import html as _html
import re
import shutil
import subprocess
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

MIN_BYTES = 10 * 1024
SKIPPED = "skipped: "
_CHROMIUM_BINS = ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable")


def is_skipped(res: str) -> bool:
    return res.startswith(SKIPPED)


def _title(html_path: Path) -> str:
    m = re.search(r"<title>(.*?)</title>", html_path.read_text(encoding="utf-8"), re.DOTALL)
    return _html.unescape(m.group(1)).strip() if m else "Informe OSINT"


def _header(title: str) -> str:
    t = _html.escape(title)
    return ('<div style="font:8px sans-serif;color:#555;width:100%;padding:0 15mm;'
            f'display:flex;justify-content:space-between"><span>{t}</span>'
            '<span>osint-term · confidencial</span></div>')


_FOOTER = ('<div style="font:8px sans-serif;color:#555;width:100%;padding:0 15mm;'
           'display:flex;justify-content:space-between"><span class="date"></span>'
           '<span>Página <span class="pageNumber"></span> de <span class="totalPages"></span></span></div>')


def _chromium(src: Path, out: Path) -> str | None:
    # la API sync de Playwright no admite un bucle asyncio activo en el hilo: se aísla en un hilo propio
    with ThreadPoolExecutor(max_workers=1) as ex:
        return ex.submit(_chromium_sync, src, out).result()


def _chromium_sync(src: Path, out: Path) -> str | None:
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return "playwright no instalado (pip install playwright)"
    exe = next((p for b in _CHROMIUM_BINS if (p := shutil.which(b))), None)
    try:
        with sync_playwright() as pw:
            browser = pw.chromium.launch(executable_path=exe) if exe else pw.chromium.launch()
            try:
                page = browser.new_page()
                page.goto(src.resolve().as_uri(), wait_until="load")
                page.emulate_media(media="print")
                page.pdf(path=str(out), format="A4", print_background=True,
                         display_header_footer=True, header_template=_header(_title(src)),
                         footer_template=_FOOTER,
                         margin={"top": "15mm", "bottom": "15mm", "left": "15mm", "right": "15mm"})
            finally:
                browser.close()
    except Exception as e:  # noqa: BLE001 — cualquier fallo de navegador degrada al siguiente backend
        return f"chromium falló: {type(e).__name__}: {str(e).splitlines()[0] if str(e) else ''}"
    return None


def _weasy(src: Path, out: Path) -> str | None:
    try:
        from weasyprint import CSS, HTML  # type: ignore[import-not-found,unused-ignore]
    except (ImportError, OSError) as e:
        return f"weasyprint no disponible ({type(e).__name__})"
    css = CSS(string="@page{size:A4;margin:15mm;@top-left{content:string(doc-title);font-size:8pt}"
                     "@bottom-right{content:'Página ' counter(page) ' de ' counter(pages);font-size:8pt}}")
    try:
        HTML(filename=str(src)).write_pdf(str(out), stylesheets=[css])
    except Exception as e:  # noqa: BLE001
        return f"weasyprint falló: {type(e).__name__}: {e}"
    return None


def _wkhtml(src: Path, out: Path) -> str | None:
    exe = shutil.which("wkhtmltopdf")
    if not exe:
        return "wkhtmltopdf no está en PATH"
    cmd = [exe, "--quiet", "--enable-local-file-access", "--print-media-type", "--page-size", "A4",
           "-T", "15mm", "-B", "15mm", "-L", "15mm", "-R", "15mm",
           "--header-center", _title(src), "--header-font-size", "8", "--header-spacing", "4",
           "--footer-right", "Página [page] de [topage]", "--footer-font-size", "8", "--footer-spacing", "4",
           str(src), str(out)]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=180, check=False)
    except (OSError, subprocess.TimeoutExpired) as e:
        return f"wkhtmltopdf falló: {type(e).__name__}"
    if r.returncode != 0 and not out.exists():
        return f"wkhtmltopdf falló (código {r.returncode}): {r.stderr.strip()[:200]}"
    return None


BACKENDS: list[tuple[str, Callable[[Path, Path], str | None]]] = [
    ("chromium", _chromium), ("weasyprint", _weasy), ("wkhtmltopdf", _wkhtml)]


def build_pdf(html_path: str | Path, out_path: str | Path) -> str:
    src, out = Path(html_path), Path(out_path)
    if not src.is_file():
        return f"{SKIPPED}no existe el html {src}"
    out.parent.mkdir(parents=True, exist_ok=True)
    motivos: list[str] = []
    for name, fn in BACKENDS:
        out.unlink(missing_ok=True)
        err = fn(src, out)
        if err is None and out.is_file() and out.stat().st_size > 0:
            return str(out)
        motivos.append(f"{name}: {err or 'PDF vacío'}")
    out.unlink(missing_ok=True)
    return SKIPPED + "; ".join(motivos)
