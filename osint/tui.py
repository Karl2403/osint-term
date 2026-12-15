"""Interfaz guiada. Diseñada para no tener que saber OSINT."""
from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import shutil
import subprocess
import time
import webbrowser
from pathlib import Path

from rich.align import Align
from rich.console import Console, Group
from rich.live import Live
from rich.markup import escape
from rich.panel import Panel
from rich.prompt import Confirm, Prompt
from rich.table import Table
from rich.text import Text

from .cli import TYPE_NAMES, detect
from .core import config
from .core.explain import SEV_LABEL, explain, headline
from .core.graph import Graph
from .core.http import Http, preflight
from .core.keys import status
from .core.models import SEV_RANK, E, Entity, Sev
from .core.ratelimit import Limiter
from .core.registry import REGISTRY, catalogue, select, skipped
from .core.runner import Runner
from .report.writers import Reporter

console = Console()
log = logging.getLogger(__name__)

BANNER = r"""
   ____  _____ _____ _   _ _______   _______ ______ _____  __  __
  / __ \/ ____|_   _| \ | |__   __| |__   __|  ____|  __ \|  \/  |
 | |  | | (___   | | |  \| |  | |       | |  | |__  | |__) | \  / |
 | |  | |\___ \  | | | . ` |  | |       | |  |  __| |  _  /| |\/| |
 | |__| |____) |_| |_| |\  |  | |       | |  | |____| | \ \| |  | |
  \____/|_____/|_____|_| \_|  |_|       |_|  |______|_|  \_\_|  |_|
"""

GOALS: dict[str, tuple[str, str, tuple[str, ...]]] = {
    "1": ("¿Quién está detrás?", "Titular, empresa, correos y datos de contacto",
          ("dns", "web", "email", "person", "company", "username")),
    "2": ("Servidores e infraestructura", "DNS, IPs, puertos, certificados, tecnologías y subdominios",
          ("dns", "ip", "asn", "web", "intel", "url")),
    "3": ("Correos y filtraciones", "Brechas, cuentas registradas, Gravatar y pastes",
          ("email", "leak", "username")),
    "4": ("Cuentas y perfiles", "Redes sociales, foros, repositorios y alias",
          ("username", "person", "email")),
    "5": ("Teléfono", "País, operadora, tipo de línea y rastros públicos", ("phone", "person")),
    "6": ("Imágenes y documentos", "Metadatos, GPS, autor, hashes y búsqueda inversa",
          ("media", "hash")),
    "7": ("Criptomonedas", "Saldo, movimientos y contrapartes de una dirección", ("crypto",)),
    "8": ("Todo", "Ejecuta el catálogo completo según el tipo de objetivo", ()),
}

INTENSITY = {
    "1": ("Rápido", "1 nivel, solo fuentes públicas", "quick"),
    "2": ("Equilibrado", "recomendado: 2 niveles, sin tocar el objetivo de forma intrusiva", "passive"),
    "3": ("Profundo", "ACTIVO: escanea puertos, AXFR, SMTP y rutas sensibles (solo con autorización)", "full"),
    "4": ("Sigiloso", "pasa por Tor (debe estar arrancado), lento pero discreto", "stealth"),
}

EXAMPLES = ("ejemplo.com · 203.0.113.10 · ana@ejemplo.com · @ana_lo · +34600123456 · "
            "https://bit.ly/x · AS15169 · foto.jpg · informe.pdf · 0x… / bc1…")

TYPE_HELP = {
    "domain": "dominio", "ip": "dirección IP", "email": "correo", "username": "alias/usuario",
    "person": "nombre de persona", "phone": "teléfono", "company": "empresa", "url": "URL",
    "hash": "hash de fichero", "asn": "sistema autónomo", "crypto": "cartera cripto",
    "image": "imagen local", "doc": "documento local", "cidr": "rango de red",
}


def banner() -> Panel:
    return Panel(Align.center(Text(BANNER, style="bold cyan")), border_style="cyan",
                 subtitle="[dim]recolección de fuentes abiertas · uso educativo y autorizado[/dim]",
                 padding=(0, 1))


def pause() -> None:
    Prompt.ask("[dim]Enter para continuar[/dim]", default="", show_default=False)


def open_file(path: Path) -> None:
    """Abre un fichero en el navegador; en WSL usa el navegador de Windows."""
    try:
        if "microsoft" in os.uname().release.lower() and shutil.which("wslview"):
            subprocess.Popen(["wslview", str(path)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        elif "microsoft" in os.uname().release.lower() and shutil.which("explorer.exe"):
            win = subprocess.run(["wslpath", "-w", str(path)], check=False,
                                 capture_output=True, text=True).stdout.strip()
            subprocess.Popen(["explorer.exe", win], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        else:
            webbrowser.open(path.resolve().as_uri())
    except Exception as exc:  # noqa: BLE001
        log.debug("no se pudo abrir %s: %s", path, exc)
    console.print(f"[dim]Informe: {path}[/dim]")


def main_menu() -> str:
    console.clear()
    console.print(banner())
    t = Table(show_header=False, box=None, padding=(0, 2))
    t.add_column(style="bold cyan", width=3)
    t.add_column()
    for key, (title, desc, _) in GOALS.items():
        t.add_row(key, f"[bold]{title}[/bold]\n[dim]{desc}[/dim]")
    t.add_row("")
    t.add_row("m", "[bold]Elegir módulos a mano[/bold]\n[dim]para usuarios avanzados[/dim]")
    t.add_row("r", "[bold]Resultados anteriores[/bold]\n[dim]abrir un informe ya generado[/dim]")
    t.add_row("k", "[bold]Estado de las APIs[/bold]\n[dim]qué servicios opcionales están activos[/dim]")
    t.add_row("l", "[bold]Catálogo de módulos[/bold]")
    t.add_row("q", "[bold]Salir[/bold]")
    console.print(Panel(t, title="[bold]¿Qué quieres averiguar?[/bold]", border_style="cyan"))
    return Prompt.ask("[cyan]Opción[/cyan]", choices=list(GOALS) + ["m", "r", "k", "l", "q"], default="8")


def pick_target() -> Entity | None:
    console.print(f"\n[dim]{EXAMPLES}[/dim]")
    console.print("[dim]Para imágenes y documentos puedes arrastrar el archivo a la terminal. "
                  "Vacío para volver.[/dim]")
    while True:
        value = Prompt.ask("[cyan]Objetivo[/cyan]", default="", show_default=False).strip()
        if not value:
            return None
        try:
            ent = detect(value)
        except ValueError as exc:
            console.print(f"[yellow]{escape(str(exc))}. Prueba otra vez.[/yellow]")
            continue
        label = TYPE_HELP.get(ent.type.value, ent.type.value)
        if Confirm.ask(f"Detectado como [bold]{label}[/bold] ({escape(ent.value)}). ¿Correcto?",
                       default=True):
            return ent
        choices = [t for t in TYPE_HELP if t not in ("image", "doc")]
        t = Prompt.ask("[cyan]Tipo[/cyan]", choices=choices, default=ent.type.value)
        try:
            return Entity(TYPE_NAMES[t], value.strip().strip("'\""))
        except ValueError as exc:
            console.print(f"[yellow]{escape(str(exc))}[/yellow]")


def pick_intensity() -> str:
    t = Table(show_header=False, box=None, padding=(0, 2))
    t.add_column(style="bold cyan", width=3)
    t.add_column()
    for key, (name, desc, _) in INTENSITY.items():
        t.add_row(key, f"[bold]{name}[/bold] [dim]— {desc}[/dim]")
    console.print(Panel(t, title="[bold]¿Cuánto quieres profundizar?[/bold]", border_style="cyan"))
    key = Prompt.ask("[cyan]Intensidad[/cyan]", choices=list(INTENSITY), default="2")
    return INTENSITY[key][2]


def menu(etype: E | None = None) -> list[str]:
    """Selector interactivo de módulos. Devuelve ids elegidos."""
    mods = [m for m in sorted(REGISTRY.values(), key=lambda m: m.id)
            if etype is None or etype in m.targets]
    have = set(config.load_keys())
    t = Table(show_header=True, header_style="dim", box=None, padding=(0, 1))
    t.add_column("#", style="bold cyan", justify="right")
    t.add_column("módulo", style="cyan")
    t.add_column("modo")
    t.add_column("descripción")
    for i, m in enumerate(mods, 1):
        mode = "pasivo" if m.passive else "[orange1]activo[/orange1]"
        if m.requires_keys and not all(k in have for k in m.requires_keys):
            mode += " [dim](sin clave)[/dim]"
        t.add_row(str(i), m.id, mode, m.description)
    console.print(Panel(t, title="[bold]Módulos disponibles[/bold]", border_style="cyan"))
    raw = Prompt.ask("[cyan]Números separados por comas (o 'todos')[/cyan]", default="todos")
    if raw.strip().lower() in ("todos", "all", "*"):
        return [m.id for m in mods]
    picked: list[str] = []
    for part in raw.replace(" ", "").split(","):
        if "-" in part:
            a, _, b = part.partition("-")
            if a.isdigit() and b.isdigit():
                picked += [mods[i - 1].id for i in range(int(a), int(b) + 1) if 0 < i <= len(mods)]
        elif part.isdigit() and 0 < int(part) <= len(mods):
            picked.append(mods[int(part) - 1].id)
    return list(dict.fromkeys(picked))


class UiSink:
    def __init__(self, base: Reporter) -> None:
        self.base = base
        self.recent: list = []
        self.all: list = []
        self.counts = {s: 0 for s in Sev}
        self.errors = 0

    def emit(self, res) -> None:
        self.base.emit(res)
        self.all.append(res)
        if res.kind == "error":
            self.errors += 1
            return
        self.counts[res.severity] += 1
        self.recent = (self.recent + [res])[-12:]

    def view(self, elapsed: float, runner: Runner | None = None) -> Group:
        head = Table.grid(expand=True)
        for _ in range(5):
            head.add_column(justify="center")
        head.add_row(f"[red]{self.counts[Sev.CRIT]} críticos[/red]",
                     f"[orange1]{self.counts[Sev.HIGH]} altos[/orange1]",
                     f"[yellow]{self.counts[Sev.MED]} medios[/yellow]",
                     f"[green]{self.counts[Sev.LOW]} bajos[/green]",
                     f"[dim]{self.errors} incidencias[/dim]")
        rows = Table(show_header=False, box=None, expand=True, padding=(0, 1))
        rows.add_column(width=10)
        rows.add_column(overflow="ellipsis", no_wrap=True)
        for r in self.recent:
            color = {"critical": "red", "high": "orange1", "medium": "yellow",
                     "low": "green", "info": "blue"}[r.severity.value]
            rows.add_row(f"[{color}]■ {r.severity.value}[/{color}]",
                         f"[dim]{escape(r.module)}[/dim] {escape(r.title[:110])}")
        prog = ""
        if runner:
            st = runner.status
            running = sorted(runner.current)[:3]
            prog = (f"nivel {st['level']} · módulos {st['done']}/{st['total']} · "
                    f"entidades {runner.counts['expanded']} · peticiones {runner.http.requests}")
            if running:
                prog += "\n[dim]" + escape(" | ".join(x[:60] for x in running)) + "[/dim]"
        return Group(
            Panel(rows, title=f"[bold]Recolectando[/bold] · {len(self.all) - self.errors} resultados · "
                              f"{elapsed:.0f}s", border_style="cyan"),
            head, Text.from_markup(prog) if prog else Text(""),
            Text("Ctrl+C para detener y guardar lo obtenido", style="dim"))


async def run_scan(ent: Entity, categories: tuple[str, ...], cfg: dict, sink: UiSink,
                   graph: Graph, only: set[str] | None = None) -> Runner:
    keyset = set(cfg["keys"])
    http = Http(cfg, Limiter(cfg["rate"], jitter=cfg["jitter"]))
    runner = Runner(cfg, http, graph, sink)
    started = time.time()
    with Live(sink.view(0), console=console, refresh_per_second=6, transient=False) as live:
        async def ticker() -> None:
            while True:
                live.update(sink.view(time.time() - started, runner))
                await asyncio.sleep(0.3)

        task = asyncio.create_task(ticker())
        try:
            await runner.run([ent], categories=set(categories) or None, only=only,
                             depth=int(cfg["depth"]), safe=bool(cfg["safe"]), keys=keyset)
        finally:
            task.cancel()
            await http.close()
            live.update(sink.view(time.time() - started, runner))
    return runner


def show_summary(reporter: Reporter, results: list, graph: Graph, interrupted: bool) -> None:
    console.clear()
    console.print(banner())
    real = [r for r in results if r.kind != "error"]
    ranked = sorted(real, key=lambda r: (SEV_RANK[r.severity], -r.confidence))
    if interrupted:
        console.print("[yellow]Análisis interrumpido: se muestran los resultados obtenidos.[/yellow]")
    if not ranked:
        console.print(Panel("[yellow]No se ha encontrado nada relevante.[/yellow]\n"
                            "[dim]Prueba con más profundidad, con otro objetivo o revisa las "
                            "incidencias abajo.[/dim]", border_style="yellow"))
    else:
        console.print(Panel(headline(results), title="[bold]Resumen[/bold]", border_style="cyan"))
    for sev in (Sev.CRIT, Sev.HIGH, Sev.MED, Sev.LOW):
        group = [r for r in ranked if r.severity is sev]
        if not group:
            continue
        color = {Sev.CRIT: "red", Sev.HIGH: "orange1", Sev.MED: "yellow", Sev.LOW: "green"}[sev]
        limit = 25 if sev in (Sev.CRIT, Sev.HIGH, Sev.MED) else 15
        body = Text()
        for r in group[:limit]:
            body.append(f"■ {r.title}", style=color)
            if r.entity.depth > 0 or r.entity.type is not E.DOMAIN:
                body.append(f"  [{r.entity.value[:50]}]", style="dim")
            body.append(f"\n  {explain(r)}\n", style="dim")
            if r.source:
                body.append(f"  {r.source[:110]}\n", style="dim blue")
        if len(group) > limit:
            body.append(f"… y {len(group) - limit} más en el informe\n", style="dim")
        console.print(Panel(body, title=f"[bold]{SEV_LABEL[sev]}[/bold] ({len(group)})",
                            border_style=color))
    info = [r for r in ranked if r.severity is Sev.INFO]
    errors = [r for r in results if r.kind == "error"]
    if errors:
        body = Text()
        for r in errors[:12]:
            body.append(f"· {r.module}: {r.title[:110]}\n", style="dim")
        if len(errors) > 12:
            body.append(f"… y {len(errors) - 12} más\n", style="dim")
        console.print(Panel(body, title=f"[dim]Incidencias de módulos ({len(errors)})[/dim]",
                            border_style="dim"))
    console.print(f"[dim]{len(real)} resultados ({len(info)} informativos) · grafo con "
                  f"{graph.stats()['nodes']} nodos · informe en {reporter.dir}[/dim]")


def after_scan(reporter: Reporter, graph: Graph, results: list) -> str:
    while True:
        t = Table(show_header=False, box=None, padding=(0, 2))
        t.add_column(style="bold cyan", width=3)
        t.add_column()
        t.add_row("o", "Abrir el informe HTML en el navegador")
        t.add_row("i", "Ver también los resultados informativos")
        t.add_row("g", "Ver el mapa de conexiones (Mermaid) y exportar grafo")
        t.add_row("n", "Analizar otro objetivo")
        t.add_row("q", "Salir")
        console.print(Panel(t, border_style="cyan"))
        action = Prompt.ask("[cyan]Ahora[/cyan]", choices=["o", "i", "g", "n", "q"], default="n")
        if action == "o":
            open_file(reporter.dir / "report.html")
        elif action == "i":
            info = [r for r in results if r.kind != "error" and r.severity is Sev.INFO]
            for r in info[:150]:
                console.print(f"[blue]·[/blue] {escape(r.title)} [dim]({escape(r.module)})[/dim]")
                if r.source:
                    console.print(f"  [dim]{escape(r.source[:120])}[/dim]")
            if len(info) > 150:
                console.print(f"[dim]… y {len(info) - 150} más en el informe[/dim]")
        elif action == "g":
            p = graph.export(reporter.dir / "graph.mermaid", "mermaid")
            for fmt in ("graphml", "json"):
                with contextlib.suppress(Exception):
                    graph.export(reporter.dir / f"graph.{fmt}", fmt)
            text = p.read_text(encoding="utf-8")
            console.print(text if len(text) < 6000 else text[:6000] + "\n…")
            console.print(f"[dim]Grafos guardados en {reporter.dir} (mermaid, graphml, json). "
                          "Pega el .mermaid en https://mermaid.live para verlo.[/dim]")
        else:
            return action


def show_apis() -> None:
    t = Table(box=None)
    t.add_column("Servicio")
    t.add_column("Estado")
    t.add_column("Activa")
    for name, ok in status().items():
        t.add_row(name, "[green]activo[/green]" if ok else "[dim]sin clave[/dim]",
                  f"[dim]{config.KEY_INFO.get(name, '')}[/dim]")
    kf = config.find_file("keys.yaml")
    console.print(Panel(t, title="APIs opcionales", border_style="cyan",
                        subtitle=f"[dim]claves en {kf or 'keys.yaml (no encontrado)'}[/dim]"))
    pause()


def show_catalogue() -> None:
    from .cli import print_catalogue
    print_catalogue()
    pause()


def show_past() -> None:
    out = Path(config.load()["out_dir"])
    dirs = sorted((p for p in out.glob("*") if p.is_dir()), key=lambda p: p.stat().st_mtime,
                  reverse=True)[:15] if out.exists() else []
    if not dirs:
        console.print("[dim]Todavía no hay informes.[/dim]")
        pause()
        return
    for i, d in enumerate(dirs, 1):
        console.print(f"[cyan]{i:>2}[/cyan] {escape(d.name)}")
    pick = Prompt.ask("[cyan]número (vacío para volver)[/cyan]", default="", show_default=False)
    try:
        target = dirs[int(pick) - 1]
    except (ValueError, IndexError):
        return
    report = target / "report.html"
    if report.exists():
        open_file(report)
    else:
        console.print(f"[yellow]Ese análisis no tiene informe HTML. Carpeta: {target}[/yellow]")
    pause()


def scan_flow(categories: tuple[str, ...], only: set[str] | None = None,
              ent: Entity | None = None, profile: str | None = None) -> bool:
    """Devuelve False si el usuario quiere salir."""
    ent = ent or pick_target()
    if ent is None:
        return True
    profile = profile or pick_intensity()
    cfg = config.load(profile)
    if only and any(not REGISTRY[m].passive for m in only):
        cfg["safe"] = False
    keyset = set(cfg["keys"])
    mods = select(ent.type, categories=set(categories) or None, only=only, safe=cfg["safe"], keys=keyset)
    skip = skipped(ent.type, categories=set(categories) or None, safe=cfg["safe"], keys=keyset)
    if only:
        skip = {k: v for k, v in skip.items() if k in only}

    lines = [f"[bold]Objetivo:[/bold] {escape(ent.value)}  [dim]({TYPE_HELP.get(ent.type.value)})[/dim]",
             (f"[bold]Perfil:[/bold] {profile} · profundidad {cfg['depth']} · "
              f"{'pasivo' if cfg['safe'] else '[orange1]ACTIVO[/orange1]'} · "
              f"máx. {cfg['max_entities']} entidades"),
             f"[bold]Módulos iniciales:[/bold] {len(mods)} — [dim]{', '.join(m.id for m in mods)}[/dim]"]
    if skip:
        lines.append("[bold]Omitidos:[/bold] [dim]" + "; ".join(f"{k} ({v})" for k, v in sorted(skip.items()))
                     + "[/dim]")
    if not cfg["safe"]:
        lines.append("[orange1]El modo activo interactúa directamente con el objetivo. "
                     "Úsalo solo contra sistemas propios o con autorización.[/orange1]")
    console.print(Panel("\n".join(lines), border_style="cyan", title="[bold]Confirmar[/bold]"))
    if not mods:
        console.print("[yellow]Ningún módulo de este objetivo aplica a ese tipo de búsqueda. "
                      "Prueba la opción 8 (Todo).[/yellow]")
        pause()
        return True
    err = preflight(cfg)
    if err:
        console.print(f"[red]{err}[/red]")
        pause()
        return True
    if not Confirm.ask("[cyan]¿Lanzar?[/cyan]", default=True):
        return True

    meta = {"profile": profile, "depth": cfg["depth"], "safe": cfg["safe"], "seeds": [ent.key]}
    reporter = Reporter(Path(cfg["out_dir"]), ent.value, meta)
    sink = UiSink(reporter)
    graph = Graph()
    interrupted = False
    try:
        asyncio.run(run_scan(ent, categories, cfg, sink, graph, only))
    except KeyboardInterrupt:
        interrupted = True
    finally:
        reporter.close()
        reporter.write_all()
    show_summary(reporter, sink.all, graph, interrupted)
    return after_scan(reporter, graph, sink.all) != "q"


def run_tui() -> int:
    try:
        while True:
            choice = main_menu()
            if choice == "q":
                return 0
            if choice == "k":
                show_apis()
                continue
            if choice == "r":
                show_past()
                continue
            if choice == "l":
                show_catalogue()
                continue
            if choice == "m":
                ent = pick_target()
                if ent is None:
                    continue
                picked = menu(ent.type)
                if not picked:
                    continue
                if not scan_flow((), set(picked), ent=ent, profile="passive"):
                    return 0
                continue
            if not scan_flow(GOALS[choice][2]):
                return 0
    except (KeyboardInterrupt, EOFError):
        console.print()
        return 130


__all__ = ["catalogue", "menu", "run_tui"]
