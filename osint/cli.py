from __future__ import annotations

import argparse
import asyncio
import ipaddress
import re
import sys
from pathlib import Path

from rich.console import Console
from rich.markup import escape
from rich.table import Table

from . import __version__
from .core import config, keys
from .core.explain import explain
from .core.graph import Graph
from .core.http import Http, preflight
from .core.models import E, Entity, Sev
from .core.ratelimit import Limiter
from .core.registry import REGISTRY, catalogue, load_modules, select, skipped
from .core.runner import Runner
from .report.writers import Reporter

_FAILED = load_modules()

console = Console()
COLORS = {Sev.CRIT: "red", Sev.HIGH: "orange1", Sev.MED: "yellow",
          Sev.LOW: "green", Sev.INFO: "blue"}
CRYPTO_RX = re.compile(r"^(bc1[a-z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34}|0x[a-fA-F0-9]{40})$")
HASH_RX = re.compile(r"^(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})$")
IMAGE_EXT = {".jpg", ".jpeg", ".png", ".webp", ".tif", ".tiff", ".heic", ".gif", ".bmp"}
DOC_EXT = {".pdf", ".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".docm", ".xlsm"}
TYPE_NAMES = {t.value: t for t in E if t not in (E.CERT, E.SOCIAL)}


def clean_input(value: str) -> str:
    v = value.strip()
    # rutas arrastradas a la terminal: 'ruta con espacios' o "ruta"
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
        v = v[1:-1]
    return v.replace("\\ ", " ").strip()


def detect(value: str, forced: str | None = None) -> Entity:
    """Deduce el tipo de entidad. Lanza ValueError si no es válido."""
    v = clean_input(value)
    if not v:
        raise ValueError("objetivo vacío")
    if forced:
        if forced not in TYPE_NAMES:
            raise ValueError(f"tipo desconocido: {forced}")
        return Entity(TYPE_NAMES[forced], v)
    p = Path(v).expanduser()
    if p.suffix.lower() in IMAGE_EXT | DOC_EXT and not v.lower().startswith(("http://", "https://")):
        if not p.is_file():
            raise ValueError(f"no existe el archivo {p}")
        return Entity(E.IMAGE if p.suffix.lower() in IMAGE_EXT else E.DOC, str(p.resolve()))
    if v.lower().startswith(("http://", "https://")):
        return Entity(E.URL, v)
    if re.fullmatch(r"(?i)AS\d{1,10}", v):
        return Entity(E.ASN, v)
    if CRYPTO_RX.match(v):
        return Entity(E.CRYPTO, v)
    if HASH_RX.match(v) and not v.isdigit():
        return Entity(E.HASH, v)
    try:
        ipaddress.ip_address(v)
        return Entity(E.IP, v)
    except ValueError:
        pass
    if "/" in v:
        try:
            ipaddress.ip_network(v, strict=False)
            return Entity(E.CIDR, v)
        except ValueError:
            pass
    if "@" in v and not v.startswith("@") and "." in v.split("@")[-1]:
        return Entity(E.EMAIL, v)
    digits = re.sub(r"[\s().-]", "", v)
    if (digits.startswith("+") and digits[1:].isdigit() and len(digits) >= 8) or (
            digits.isdigit() and 8 <= len(digits) <= 15):
        return Entity(E.PHONE, v)
    if " " in v:
        return Entity(E.PERSON, v)
    if "." in v and not v.startswith("@"):
        ent = Entity.maybe(E.DOMAIN, v)
        if ent:
            return ent
    return Entity(E.USERNAME, v.lstrip("@"))


def render(res) -> None:
    if res.kind == "error":
        console.print(f"[dim]! {escape(res.module)}: {escape(res.title)}[/dim]")
        return
    color = COLORS[res.severity]
    mark = "→" if res.kind == "entity" else "■"
    console.print(f"[{color}]{mark} {res.severity.value:8}[/{color}] "
                  f"[dim]{res.module:22} c{res.confidence:<3}[/dim] {escape(res.title)}")
    if res.source:
        console.print(f"  [dim]{escape(res.source[:140])}[/dim]")


class CliSink:
    def __init__(self, base: Reporter, quiet: bool) -> None:
        self.base, self.quiet = base, quiet

    def emit(self, res) -> None:
        self.base.emit(res)
        if not self.quiet or res.severity in (Sev.CRIT, Sev.HIGH, Sev.MED):
            render(res)


def build_cfg(args) -> dict:
    cfg = config.load(args.profile, Path(args.config) if args.config else None)
    overrides = {"concurrency": args.concurrency, "depth": args.depth, "proxy": args.proxy,
                 "max_entities": args.max_entities, "timeout": args.timeout}
    for k, v in overrides.items():
        if v is not None:
            cfg[k] = v
    if args.tor:
        cfg["tor"] = True
    if args.insecure:
        cfg["insecure"] = True
    if args.no_cache:
        cfg["cache"] = False
    if args.active:
        cfg["safe"] = False
    if args.passive:
        cfg["safe"] = True
    if args.no_harvest:
        cfg["harvest"] = False
    cfg["ports"] = args.ports or ""
    return cfg


async def execute(args) -> int:
    try:
        cfg = build_cfg(args)
    except FileNotFoundError as exc:
        console.print(f"[red]{exc}[/red]")
        return 2
    try:
        seeds = [detect(t, args.type) for t in args.targets]
    except ValueError as exc:
        console.print(f"[red]Objetivo no válido:[/red] {escape(str(exc))}")
        return 2
    err = preflight(cfg)
    if err:
        console.print(f"[red]{err}[/red]")
        return 2

    only = set(args.only.split(",")) if args.only else None
    cats = set(args.category.split(",")) if args.category else None
    keyset = set(cfg["keys"])
    meta: dict = {"profile": cfg["profile"], "depth": cfg["depth"], "safe": cfg["safe"],
                  "type": seeds[0].type.value, "seeds": [s.key for s in seeds], "version": __version__,
                  "skipped": {}}
    for s in seeds:
        meta["skipped"].update(skipped(s.type, categories=cats, safe=cfg["safe"], keys=keyset))
    reporter = Reporter(Path(cfg["out_dir"]), seeds[0].value, meta)
    graph = Graph()
    http = Http(cfg, Limiter(cfg["rate"], jitter=cfg["jitter"]))
    runner = Runner(cfg, http, graph, CliSink(reporter, args.quiet))

    console.print(f"[bold]objetivo[/bold] {escape(', '.join(f'{s.value} ({s.type.value})' for s in seeds))}  "
                  f"[dim]perfil={cfg['profile']} profundidad={cfg['depth']} "
                  f"modo={'pasivo' if cfg['safe'] else 'ACTIVO'}[/dim]")
    for s in seeds:
        mods = select(s.type, categories=cats, only=only, safe=cfg["safe"], keys=keyset)
        skip = skipped(s.type, categories=cats, safe=cfg["safe"], keys=keyset)
        console.print(f"[dim]{len(mods)} módulos para {escape(s.value)}"
                      + (f" · omitidos: {', '.join(sorted(skip))}" if skip else "") + "[/dim]")
        if not mods:
            console.print(f"[yellow]Ningún módulo aplica a {s.type.value} con estos filtros.[/yellow]")
    console.print()
    interrupted = False
    try:
        await runner.run(seeds, categories=cats, only=only, depth=int(cfg["depth"]),
                         safe=bool(cfg["safe"]), keys=keyset)
    except asyncio.CancelledError:
        interrupted = True
    finally:
        await http.close()
        reporter.close()
        written = reporter.write_all(html=not args.no_html)
        if not args.no_html:
            try:
                from .report.informe import build as build_informe
                html_out = build_informe(str(reporter.dir))
                written.insert(0, html_out)
                if args.pdf:
                    from .report.pdf import build_pdf, is_skipped
                    res = build_pdf(html_out, html_out.with_suffix(".pdf"))
                    if is_skipped(res):
                        console.print(f"[yellow]{escape(res)}[/yellow]")
                    else:
                        written.insert(1, Path(res))
            except Exception as exc:  # noqa: BLE001
                console.print(f"[yellow]no se pudo generar el informe visual: {exc}[/yellow]")
        if args.graph:
            try:
                written.append(graph.export(reporter.dir / f"graph.{args.graph}", args.graph))
            except Exception as exc:  # noqa: BLE001
                console.print(f"[yellow]no se pudo exportar el grafo: {exc}[/yellow]")

    t = Table(title="Resumen" + (" (interrumpido)" if interrupted else ""), show_header=False)
    sev = reporter.summary()["severities"]
    t.add_row("hallazgos", f"[red]{sev['critical']} crít[/red] · [orange1]{sev['high']} altos[/orange1] · "
                           f"[yellow]{sev['medium']} medios[/yellow] · [green]{sev['low']} bajos[/green] · "
                           f"{sev['info']} info")
    t.add_row("resultados", str(runner.counts["results"]))
    t.add_row("entidades", f"{runner.counts['entities']} descubiertas · {runner.counts['expanded']} investigadas")
    t.add_row("errores de módulos", str(runner.counts["errors"]))
    t.add_row("peticiones HTTP", str(http.requests))
    t.add_row("nodos del grafo", str(graph.stats()["nodes"]))
    t.add_row("salida", str(reporter.dir))
    console.print(t)
    for p in written:
        console.print(f"[dim]{p}[/dim]")
    return 130 if interrupted else 0


def print_catalogue() -> None:
    have = set(config.load_keys())
    for cat, mods in catalogue().items():
        t = Table(title=f"[bold]{cat}[/bold]", title_justify="left", show_header=True,
                  header_style="dim", expand=False)
        t.add_column("módulo", style="cyan", no_wrap=True)
        t.add_column("objetivos")
        t.add_column("modo")
        t.add_column("descripción")
        for m in mods:
            mode = "pasivo" if m.passive else "[orange1]activo[/orange1]"
            if m.requires_keys:
                ok = all(k in have for k in m.requires_keys)
                mode += f" · {'[green]' if ok else '[dim]'}clave {'+'.join(m.requires_keys)}{'[/green]' if ok else '[/dim]'}"
            t.add_row(m.id, ",".join(x.value for x in m.targets), mode, m.description)
        console.print(t)
    console.print(f"\n[dim]{len(REGISTRY)} módulos. Los activos solo corren con -p full o --active.[/dim]")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="osint", description="Framework OSINT de terminal",
        epilog="Ejemplos:  osint ejemplo.com · osint -p full 203.0.113.10 · "
               "osint ana@ejemplo.com -c email · osint foto.jpg · osint -t company \"Acme SL\"")
    p.add_argument("targets", nargs="*", help="dominio, IP, email, usuario, teléfono, URL, hash, "
                                              "cartera cripto, ASN, imagen o documento")
    p.add_argument("-t", "--type", choices=sorted(TYPE_NAMES), help="forzar el tipo de objetivo")
    p.add_argument("-c", "--category", help="categorías separadas por comas (dns,web,ip,…)")
    p.add_argument("-m", "--only", help="módulos (o categorías) concretos: dns.records,web.headers")
    p.add_argument("-d", "--depth", type=int, default=None, help="niveles de recursión")
    p.add_argument("-p", "--profile", default="passive", choices=list(config.PROFILES),
                   help="quick | passive (defecto) | full (activo) | stealth (Tor)")
    p.add_argument("--active", action="store_true", help="permite módulos activos (puertos, AXFR…)")
    p.add_argument("--passive", action="store_true", help="fuerza modo pasivo aunque el perfil sea full")
    p.add_argument("--concurrency", type=int, default=None)
    p.add_argument("--max-entities", type=int, default=None, help="tope de entidades a investigar")
    p.add_argument("--timeout", type=float, default=None, help="timeout HTTP en segundos")
    p.add_argument("--ports", default="", help="puertos para ip.ports: 22,80,443 o 1-1024")
    p.add_argument("--tor", action="store_true", help="enrutar HTTP por Tor (127.0.0.1:9050)")
    p.add_argument("--proxy", help="proxy HTTP/SOCKS, p. ej. socks5://127.0.0.1:1080")
    p.add_argument("--insecure", action="store_true", help="no verificar certificados TLS")
    p.add_argument("--no-cache", action="store_true", help="no usar la caché de respuestas")
    p.add_argument("--no-harvest", action="store_true", help="no extraer entidades de los textos")
    p.add_argument("--no-html", action="store_true")
    p.add_argument("--pdf", action="store_true", help="genera también el .pdf junto al .html")
    p.add_argument("-q", "--quiet", action="store_true", help="mostrar solo hallazgos medios o superiores")
    p.add_argument("--graph", choices=["dot", "graphml", "json", "mermaid", "neo4j"])
    p.add_argument("--config", help="YAML de configuración adicional")
    p.add_argument("--list", action="store_true", help="catálogo de módulos")
    p.add_argument("--menu", action="store_true", help="elegir módulos de forma interactiva")
    p.add_argument("--tui", action="store_true", help="interfaz guiada")
    p.add_argument("--keys", action="store_true", help="estado de las claves de API")
    p.add_argument("--face", action="store_true",
                   help="caras: detecta y busca el rostro de la imagen dada (vía normal; no uses python -m osint.face)")
    p.add_argument("--providers", default="", help="con --face: proveedores separados por comas, o all")
    p.add_argument("--face-out", default="salida/", help="con --face: directorio del informe")
    p.add_argument("--pimeyes-login", action="store_true",
                   help="abre el navegador visible, espera a que entres en PimEyes y guarda la sesión")
    p.add_argument("--version", action="version", version=f"osint-term {__version__}")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    for f in _FAILED:
        console.print(f"[yellow]aviso: módulo no cargado: {f}[/yellow]")

    if args.list:
        print_catalogue()
        return 0

    if args.face:
        if not args.targets:
            console.print("[red]--face necesita la ruta de una imagen[/red]")
            return 2
        from . import face
        fa = [args.targets[0], "--out", args.face_out, "--providers", args.providers]
        if args.depth:
            fa += ["--depth", str(args.depth)]
        return face.main(fa)

    if args.pimeyes_login:
        from . import face_pimeyes
        return face_pimeyes.login()

    if args.keys:
        for k, ok in keys.status().items():
            console.print(f"{'[green]ok[/green]   ' if ok else '[dim]falta[/dim]'}  {k:15} "
                          f"[dim]{config.KEY_INFO.get(k, '')}[/dim]")
        console.print("\n[dim]Rellena keys.yaml (o variables de entorno) para activarlas.[/dim]")
        return 0

    if args.tui or (not args.targets and not args.menu):
        from .tui import run_tui
        return run_tui()

    if args.menu:
        if not args.targets:
            args.targets = [console.input("[bold]objetivo[/bold] > ").strip()]
        try:
            ent = detect(args.targets[0], args.type)
        except ValueError as exc:
            console.print(f"[red]{escape(str(exc))}[/red]")
            return 2
        from .tui import menu
        picked = menu(ent.type)
        if not picked:
            console.print("[yellow]No se eligió ningún módulo.[/yellow]")
            return 1
        args.only = ",".join(picked)
        args.category = None
        args.active = args.active or any(not REGISTRY[m].passive for m in picked)

    import signal

    def _term(*_a) -> None:
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, _term)
    try:
        return asyncio.run(execute(args))
    except KeyboardInterrupt:
        console.print("\n[yellow]interrumpido[/yellow]")
        return 130


__all__ = ["detect", "explain", "main", "render"]

if __name__ == "__main__":
    sys.exit(main())
