"""report:build — regenera el informe HTML autocontenido de un job.

    python -m osint.report build --job <id>        # id = nombre del directorio en out/
    python -m osint.report build --job DEMO        # fixture completo, sin APIs
    python -m osint.report build --job DEMO --pdf  # además del .html, el .pdf (mismo slug)
"""
from __future__ import annotations

import argparse
import sys

from .informe import build
from .pdf import build_pdf, is_skipped


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="report:build", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", nargs="?", default="build", choices=["build", "report:build"])
    ap.add_argument("--job", required=True, help="id del job (directorio en --jobs-dir), ruta o DEMO")
    ap.add_argument("--jobs-dir", default="out", help="directorio de jobs (por defecto out)")
    ap.add_argument("--dest", default=None, help="carpeta de salida (por defecto la del job)")
    ap.add_argument("--pdf", action="store_true", help="genera también el .pdf junto al .html")
    a = ap.parse_args(argv)
    try:
        out = build(a.job, a.jobs_dir, a.dest)
    except FileNotFoundError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    print(out)
    if a.pdf:
        res = build_pdf(out, out.with_suffix(".pdf"))
        print(res, file=sys.stderr if is_skipped(res) else sys.stdout)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
