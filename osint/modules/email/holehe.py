from __future__ import annotations

import asyncio
import importlib
import inspect
import logging
from collections.abc import Callable
from functools import lru_cache
from pathlib import Path
from typing import Any
from urllib.parse import quote

from ...core.models import E, Entity, Result, Sev, result
from ...core.registry import module
from ...core.util import load_json, parse_json

M = "email.holehe"
PER_CHECK_TIMEOUT = 20.0
PARALLEL = 20
log = logging.getLogger(__name__)


@lru_cache(maxsize=1)
def holehe_checks() -> tuple[Callable[..., Any], ...]:
    """Funciones de comprobación de holehe (async (email, client, out)).

    Se cargan recorriendo el directorio del paquete: el cargador propio de holehe
    (pkgutil.walk_packages) se confunde con el paquete ``osint`` instalado en el mismo entorno.
    Devuelve una tupla vacía si holehe no está instalado.
    """
    try:
        import holehe
    except ImportError:
        return ()
    base = Path(holehe.__file__).parent / "modules"
    fns = []
    for f in sorted(base.rglob("*.py")):
        if f.name == "__init__.py":
            continue
        name = "holehe.modules." + ".".join(f.relative_to(base).with_suffix("").parts)
        try:
            mod = importlib.import_module(name)
        except Exception as exc:  # noqa: BLE001 — un módulo roto de holehe no debe tumbar el resto
            log.debug("módulo holehe roto %s: %s", name, exc)
            continue
        fn = getattr(mod, f.stem, None)
        if inspect.iscoroutinefunction(fn):
            fns.append(fn)
    return tuple(fns)


_HTTP_VERBS = {"get", "post", "head", "put", "patch", "delete", "options", "request"}


class _Recorder:
    """Proxy del cliente httpx que apunta las URLs pedidas (el endpoint que sondea cada check)."""

    def __init__(self, client: Any, urls: list[str]) -> None:
        self._client, self._urls = client, urls

    def __getattr__(self, name: str) -> Any:
        attr = getattr(self._client, name)
        if name not in _HTTP_VERBS:
            return attr

        async def call(*args: Any, **kw: Any) -> Any:
            url = args[1] if name == "request" and len(args) > 1 else (args[0] if args else kw.get("url"))
            if isinstance(url, str) and url.startswith(("http://", "https://")):
                self._urls.append(url)
            return await attr(*args, **kw)
        return call


async def run_holehe(email: str, client: Any, checks=None) -> dict[str, list]:
    """Ejecuta las comprobaciones y clasifica: existe / no existe / limitado / error."""
    checks = holehe_checks() if checks is None else checks
    sem = asyncio.Semaphore(PARALLEL)
    out: list[dict] = []
    errors: list[str] = []

    async def one(fn) -> None:
        async with sem:
            mine: list[dict] = []
            urls: list[str] = []
            try:
                await asyncio.wait_for(fn(email, _Recorder(client, urls), mine), timeout=PER_CHECK_TIMEOUT)
            except Exception as exc:  # noqa: BLE001
                errors.append(f"{getattr(fn, '__name__', '?')}: {type(exc).__name__}")
            for o in mine:
                if urls and not o.get("endpoint"):
                    o["endpoint"] = urls[-1]   # la última petición es la que decide el resultado
                    o["endpoints"] = list(dict.fromkeys(urls))
            out.extend(mine)

    await asyncio.gather(*(one(fn) for fn in checks))
    res: dict[str, list] = {"existe": [], "no_existe": [], "limitado": [], "error": errors}
    for o in out:
        if o.get("rateLimit"):
            res["limitado"].append(o.get("name"))
        elif o.get("exists"):
            res["existe"].append(o)
        else:
            res["no_existe"].append(o.get("name"))
    return res


@module("holehe", "email", (E.EMAIL,), "Servicios donde el correo tiene cuenta (comprobaciones sin login)")
async def run(ent: Entity, http, cfg) -> list[Result]:
    out: list[Result] = []
    checked: list[str] = []

    async def probe(site: dict) -> None:
        url = site["url"].format(e=quote(ent.value))
        status, _, body = await http.request(site.get("method", "GET"), url,
                                             body=site.get("body"), quiet=True)
        if status == 0 or status == 429:
            return
        checked.append(site["name"])
        hit = False
        if site.get("present") and site["present"] in body:
            hit = True
        if site.get("absent") and site["absent"] in body:
            hit = False
        if hit:
            out.append(result(M, "email", ent, f"Registrado en {site['name']}", kind="finding",
                              severity=Sev.LOW, source=url, data={"endpoint": url},
                              confidence=int(site.get("confidence", 80))))
            if site.get("username_key"):
                data = parse_json(body) or {}
                for user in (data.get("users") or [])[:3]:
                    name = user.get(site["username_key"])
                    u = Entity.maybe(E.USERNAME, name) if name else None
                    if u:
                        out.append(result(M, "email", ent, f"Usuario en {site['name']}: {u.value}",
                                          kind="entity", entity=u, confidence=85))

    checks = holehe_checks()
    if checks:
        r = await run_holehe(ent.value, http.client, checks)
        checked.extend(r["no_existe"])
        for o in r["existe"]:
            checked.append(o.get("name", "?"))
            extra = {k: o[k] for k in ("emailrecovery", "phoneNumber", "others", "endpoints") if o.get(k)}
            out.append(result(M, "email", ent, f"Registrado en {o.get('name')} ({o.get('domain')})",
                              kind="finding", severity=Sev.LOW, data=extra, confidence=80,
                              source=o.get("endpoint"),
                              note="holehe: el formulario de registro o recuperación del servicio "
                                   "indica que el correo ya tiene cuenta."))
        out.append(result(M, "email", ent,
                          f"holehe: {len(r['existe'])} con cuenta de {len(checks)} servicios "
                          f"({len(r['limitado'])} limitaron la consulta, {len(r['error'])} fallaron)",
                          data={"limitados": sorted(map(str, r["limitado"])),
                                "errores": r["error"][:50]}))
    else:
        out.append(result(M, "email", ent, "holehe no instalado: modo degradado",
                          kind="skipped", note="Instala con: pip install holehe. Se usa solo el "
                                               "catálogo propio data/registros.json."))
        await asyncio.gather(*(probe(s) for s in load_json("registros.json", [])))

    if cfg["keys"].get("github"):
        status, data = await http.json_status(
            "GET", f"https://api.github.com/search/users?q={quote(ent.value)}+in:email",
            headers={"Authorization": f"Bearer {cfg['keys']['github']}"})
        if status == 200:
            checked.append("GitHub")
        elif status in (401, 403):
            out.append(result(M, "email", ent, f"token de GitHub rechazado (HTTP {status})", kind="error"))
        for item in ((data or {}).get("items") or [])[:3]:
            u = Entity.maybe(E.USERNAME, item.get("login", ""))
            if u:
                out.append(result(M, "email", ent, f"Registrado en GitHub como {u.value}",
                                  kind="entity", entity=u, source=item.get("html_url"),
                                  confidence=95))
    out.append(result(M, "email", ent, f"Comprobados {len(checked)} servicios",
                      data={"servicios": sorted(checked)}))
    return out
