from __future__ import annotations

import asyncio
import contextlib
import contextvars
import importlib
import inspect
import logging
from collections.abc import Callable
from functools import lru_cache
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit, urlunsplit

import httpx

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


_HTTP_VERBS = {"get", "post", "head", "put", "patch", "delete", "options", "request", "stream", "send"}
_IGNORED_HOSTS = ("duckduckgo.com",)
_CURRENT: contextvars.ContextVar[list[str] | None] = contextvars.ContextVar("holehe_urls", default=None)


def endpoint_of(url: Any) -> str | None:
    """URL http(s) normalizada (sin fragmento, con query) o None si no es un endpoint válido."""
    if isinstance(url, httpx.URL):
        url = str(url)
    if not isinstance(url, str):
        return None
    sp = urlsplit(url.strip())
    host = (sp.hostname or "").lower()
    if sp.scheme not in ("http", "https") or not host:
        return None  # data:, about:, relativas…
    if any(host == h or host.endswith("." + h) for h in _IGNORED_HOSTS) or "anomaly" in sp.path.lower():
        return None
    return urlunsplit((sp.scheme, sp.netloc, sp.path, sp.query, ""))


def _record(urls: list[str], url: Any) -> None:
    ep = endpoint_of(url)
    if ep and (not urls or urls[-1] != ep):   # el proxy y el hook de send ven la misma petición
        urls.append(ep)


class _Recorder:
    """Proxy del cliente compartido: apunta la URL de cada petición del check."""

    def __init__(self, client: Any, urls: list[str]) -> None:
        self._client, self._urls = client, urls

    def __getattr__(self, name: str) -> Any:
        attr = getattr(self._client, name)
        if name not in _HTTP_VERBS:
            return attr

        def url_of(args: tuple, kw: dict) -> Any:
            if name == "send":
                return getattr(args[0], "url", None) if args else getattr(kw.get("request"), "url", None)
            if name in ("request", "stream"):
                return args[1] if len(args) > 1 else kw.get("url")
            return args[0] if args else kw.get("url")

        if name == "stream":   # devuelve un context manager asíncrono, no una corrutina
            def stream(*args: Any, **kw: Any) -> Any:
                _record(self._urls, url_of(args, kw))
                return attr(*args, **kw)
            return stream

        async def call(*args: Any, **kw: Any) -> Any:
            _record(self._urls, url_of(args, kw))
            return await attr(*args, **kw)
        return call


_ORIGINAL: Any = None
_DEPTH = 0


async def _send_hook(self: httpx.AsyncClient, request: httpx.Request, *a: Any, **kw: Any) -> httpx.Response:
    urls = _CURRENT.get()
    if urls is not None:
        _record(urls, request.url)
    return await _ORIGINAL(self, request, *a, **kw)


@contextlib.contextmanager
def _patched_send() -> Any:
    """Durante la ejecución de los checks, ``httpx.AsyncClient.send`` apunta la URL en la lista del
    check en curso (ContextVar). Cubre los checks que crean su propio cliente.

    El parche es reentrante con contador: solo el primero instala el hook y solo el último lo
    retira, así que ejecuciones solapadas que no terminan en orden LIFO no dejan un envoltorio huérfano.
    """
    global _ORIGINAL, _DEPTH
    if _DEPTH == 0:
        _ORIGINAL = httpx.AsyncClient.send
        httpx.AsyncClient.send = _send_hook  # type: ignore[method-assign]
    _DEPTH += 1
    try:
        yield
    finally:
        _DEPTH -= 1
        if _DEPTH == 0:
            httpx.AsyncClient.send = _ORIGINAL  # type: ignore[method-assign]
            _ORIGINAL = None


async def run_holehe(email: str, client: Any, checks=None) -> dict[str, Any]:
    """Ejecuta las comprobaciones y clasifica: existe / no existe / limitado / error."""
    checks = holehe_checks() if checks is None else checks
    sem = asyncio.Semaphore(PARALLEL)
    out: list[dict] = []
    errors: list[str] = []

    async def one(fn) -> None:
        async with sem:
            mine: list[dict] = []
            urls: list[str] = []
            token = _CURRENT.set(urls)
            try:
                await asyncio.wait_for(fn(email, _Recorder(client, urls), mine), timeout=PER_CHECK_TIMEOUT)
            except Exception as exc:  # noqa: BLE001
                errors.append(f"{getattr(fn, '__name__', '?')}: {type(exc).__name__}")
            finally:
                _CURRENT.reset(token)
            for o in mine:
                if urls and not o.get("endpoint"):
                    o["endpoint"] = urls[-1]   # la última petición es la que decide el resultado
                    o["endpoints"] = list(dict.fromkeys(urls))
            out.extend(mine)

    with _patched_send():
        await asyncio.gather(*(one(fn) for fn in checks))
    res: dict[str, Any] = {"existe": [], "no_existe": [], "limitado": [], "error": errors,
                           "ultimo_endpoint": None}
    for o in sorted(out, key=lambda o: str(o.get("name"))):
        if o.get("rateLimit"):
            res["limitado"].append(o.get("name"))
        elif o.get("exists"):
            res["existe"].append(o)
        else:
            res["no_existe"].append(o.get("name"))
    # determinista: endpoint del último positivo por nombre (con endpoint registrado)
    res["ultimo_endpoint"] = next((o["endpoint"] for o in reversed(res["existe"]) if o.get("endpoint")), None)
    return res


@module("holehe", "email", (E.EMAIL,), "Servicios donde el correo tiene cuenta (comprobaciones sin login)")
async def run(ent: Entity, http, cfg) -> list[Result]:
    out: list[Result] = []
    checked: list[str] = []
    last_endpoint: str | None = None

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
            ep = endpoint_of(url)
            ev: dict[str, Any] = {"endpoint": ep or url}
            if not ep:
                ev["motivo_sin_fuente"] = "el catálogo no dio una URL http(s) válida"
            out.append(result(M, "email", ent, f"Registrado en {site['name']}", kind="finding",
                              severity=Sev.LOW, source=ep, source_kind="url" if ep else "",
                              data=ev, confidence=int(site.get("confidence", 80))))
            if site.get("username_key"):
                payload = parse_json(body) or {}
                for user in (payload.get("users") or [])[:3]:
                    name = user.get(site["username_key"])
                    u = Entity.maybe(E.USERNAME, name) if name else None
                    if u:
                        out.append(result(M, "email", ent, f"Usuario en {site['name']}: {u.value}",
                                          kind="entity", entity=u, confidence=85))

    checks = holehe_checks()
    if checks:
        r = await run_holehe(ent.value, http.client, checks)
        checked.extend(r["no_existe"])
        last_endpoint = r["ultimo_endpoint"]
        for o in r["existe"]:
            checked.append(o.get("name", "?"))
            extra = {k: o[k] for k in ("emailrecovery", "phoneNumber", "others", "endpoints") if o.get(k)}
            endpoint = o.get("endpoint")
            if not endpoint:  # sin petición registrada no hay recurso que citar: no se inventa
                extra["motivo_sin_fuente"] = "el check no registró petición"
            out.append(result(M, "email", ent, f"Registrado en {o.get('name')} ({o.get('domain')})",
                              kind="finding", severity=Sev.LOW, data=extra, confidence=80,
                              source=endpoint, source_kind="url" if endpoint else "",
                              note="holehe: el formulario de registro o recuperación del servicio "
                                   "indica que el correo ya tiene cuenta."))
        out.append(result(M, "email", ent,
                          f"holehe: {len(r['existe'])} con cuenta de {len(checks)} servicios "
                          f"({len(r['limitado'])} limitaron la consulta, {len(r['error'])} fallaron)",
                          source=last_endpoint, source_kind="url" if last_endpoint else "",
                          data={"limitados": sorted(map(str, r["limitado"])),
                                "errores": r["error"][:50]}))
    else:
        out.append(result(M, "email", ent, "holehe no instalado: modo degradado",
                          kind="skipped", note="Instala con: pip install holehe. Se usa solo el "
                                               "catálogo propio data/registros.json."))
        await asyncio.gather(*(probe(s) for s in load_json("registros.json", [])))
        pos = sorted((r.title, r.source) for r in out if r.kind == "finding" and r.source)
        last_endpoint = pos[-1][1] if pos else None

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
                      source=last_endpoint, source_kind="url" if last_endpoint else "",
                      data={"servicios": sorted(checked)}))
    return out
