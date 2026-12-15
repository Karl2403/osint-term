"""PDF del informe: cadena de backends, degradación a skipped y enganche en report:build."""
from __future__ import annotations

from pathlib import Path

import pytest

from osint.report import pdf
from osint.report.__main__ import main as report_main


def test_build_pdf_demo(tmp_path: Path) -> None:
    assert report_main(["build", "--job", "DEMO", "--dest", str(tmp_path)]) == 0
    html = next(tmp_path.glob("*.html"))
    res = pdf.build_pdf(html, html.with_suffix(".pdf"))
    assert not pdf.is_skipped(res), res
    out = Path(res)
    assert out.is_file() and out.stat().st_size > 10 * 1024
    assert out.read_bytes()[:5] == b"%PDF-"


def test_sin_backend_skipped_con_motivo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                        capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr(pdf, "BACKENDS", [
        ("chromium", lambda s, o: "playwright no instalado"),
        ("weasyprint", lambda s, o: "weasyprint no disponible"),
        ("wkhtmltopdf", lambda s, o: "wkhtmltopdf no está en PATH")])
    rc = report_main(["build", "--job", "DEMO", "--dest", str(tmp_path), "--pdf"])
    assert rc == 0
    assert list(tmp_path.glob("*.html")) and not list(tmp_path.glob("*.pdf"))
    err = capsys.readouterr().err
    assert err.startswith("skipped: ") and "playwright no instalado" in err and "wkhtmltopdf" in err


def test_cli_pdf_junto_al_html_mismo_slug(tmp_path: Path) -> None:
    assert report_main(["build", "--job", "DEMO", "--dest", str(tmp_path), "--pdf"]) == 0
    h, p = next(tmp_path.glob("*.html")), next(tmp_path.glob("*.pdf"))
    assert h.stem == p.stem


def test_html_inexistente_skipped(tmp_path: Path) -> None:
    assert pdf.is_skipped(pdf.build_pdf(tmp_path / "no.html", tmp_path / "no.pdf"))


def test_build_pdf_dentro_de_un_bucle_asyncio(tmp_path: Path) -> None:
    import asyncio
    assert report_main(["build", "--job", "DEMO", "--dest", str(tmp_path)]) == 0
    html = next(tmp_path.glob("*.html"))

    async def go() -> str:
        return pdf.build_pdf(html, html.with_suffix(".pdf"))

    res = asyncio.run(go())
    assert not pdf.is_skipped(res), res
    assert Path(res).stat().st_size > 10 * 1024
