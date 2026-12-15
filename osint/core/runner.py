"""Orquestador: recorrido por niveles, concurrencia, alcance, deduplicado y límites."""
from __future__ import annotations

import asyncio
import re
import time
from pathlib import Path
from typing import Any

from .extract import harvest
from .http import FetchError
from .models import E, Entity, Result, Sev, result
from .registry import select
from .util import FREE_PROVIDERS, base_domain, in_scope, is_public_ip

# Solo se extraen entidades del texto de módulos donde aparecen datos del propio objetivo
# (SPF con IPs, robots/security.txt, ficheros expuestos). En el resto el texto es de terceros
# (rangos de red, buscadores, brechas…) y generaría ruido.
HARVEST_FROM = {"dns.records", "web.files", "web.exposed", "dns.axfr"}
# Dominios que estos módulos devuelven para una IP son alojados en el mismo servidor y no
# pertenecen al objetivo: se registran en el grafo pero no se investigan.
COHOSTED = {"ip.internetdb", "ip.shodan", "ip.censys"}


# Fallos de servicios externos (caídos, limitados, sin datos): no son errores del módulo.
# Se registran una sola vez por módulo como "skipped" con el motivo.
DEGRADED = re.compile(r"no disponible|sin respuesta|no respondió|límite|cuota|tiempo agotado|"
                      r"sin conexión|sin datos|HTTP \d|Ninguna fuente|no se pudo abrir|"
                      r"CDX|sin MX|puerto 25", re.IGNORECASE)


# Módulos cuyo resultado lo produce el propio análisis, sin consultar un recurso externo concreto.
LOCAL_MODULES = ("dns.records", "email.validate", "ip.geo", "phone.info")
# Módulos sin source propio que consultan siempre el mismo servicio público.
SERVICE_SOURCES = {"email.gravatar": "https://gravatar.com/", "email.xposedornot": "https://xposedornot.com/",
                   "hash.lookup": "https://hashlookup.circl.lu/"}


def default_source(module: str, ent: Entity) -> tuple[str, str] | None:
    """(source, source_kind) por defecto cuando el módulo no declaró ``source``, o None.

    Archivo local (imagen/doc) → file:// (local); URL objetivo → la propia URL (url); web.* sobre
    dominio/IP → https://host/ (url); servicios fijos → su URL (url); análisis propio (DNS, MX,
    validación, geo de IP) → local://<módulo> (local). Lo demás no tiene fuente y no entra al informe.
    """
    if module in LOCAL_MODULES:
        return f"local://{module}", "local"
    if ent.type in (E.IMAGE, E.DOC):
        return (Path(ent.value).resolve().as_uri(), "local") if Path(ent.value).exists() else None
    if ent.type is E.URL:
        return ent.value, "url"
    if module in SERVICE_SOURCES:
        return SERVICE_SOURCES[module], "url"
    if ent.type in (E.DOMAIN, E.IP) and module.startswith("web."):
        return f"https://{ent.value}/", "url"
    return None


class Runner:
    def __init__(self, cfg: dict[str, Any], http, graph, reporter) -> None:
        self.cfg = cfg
        self.http = http
        self.graph = graph
        self.reporter = reporter
        self.sem = asyncio.Semaphore(max(1, int(cfg.get("concurrency", 12))))
        self.visited: set[str] = set()
        self.roots: set[str] = set()
        self.max_entities = int(cfg.get("max_entities", 150))
        self.module_timeout = float(cfg.get("module_timeout", 150))
        self.counts = {"modules": 0, "results": 0, "errors": 0, "entities": 0, "expanded": 0}
        self.status = {"running": 0, "done": 0, "total": 0, "level": 0}
        self.current: set[str] = set()
        self.capped = False
        self._skipped: set[tuple[str, str]] = set()
        self.max_seconds = float(cfg.get("max_seconds", 0) or 0)
        self.started = time.time()

    # ── alcance ──────────────────────────────────────────────────────────
    def _set_roots(self, seeds: list[Entity]) -> None:
        for s in seeds:
            host = None
            if s.type is E.DOMAIN:
                host = s.value
            elif s.type is E.URL and s.host and not is_public_ip(s.host):
                host = s.host
            elif s.type is E.EMAIL:
                dom = s.value.rsplit("@", 1)[-1]
                if dom not in FREE_PROVIDERS:
                    host = dom
            if host:
                self.roots.add(base_domain(host))

    def _expandable(self, ent: Entity, explicit: bool) -> bool:
        if ent.type is E.DOMAIN:
            if self.roots:
                return in_scope(ent.value, self.roots)
            return explicit
        if ent.type is E.IP:
            return is_public_ip(ent.value)
        if ent.type is E.EMAIL and not explicit:
            dom = ent.value.rsplit("@", 1)[-1]
            return bool(self.roots) and in_scope(dom, self.roots)
        return explicit

    def _enqueue(self, ne: Entity, *, explicit: bool, src: str, depth: int,
                 max_depth: int, recurse: bool, nxt: list[Entity]) -> None:
        if ne.key in self.visited:
            return
        self.visited.add(ne.key)
        self.counts["entities"] += 1
        self.graph.add_entity(ne, src)
        if not recurse or depth >= max_depth or not self._expandable(ne, explicit):
            return
        if self.counts["expanded"] >= self.max_entities:
            if not self.capped:
                self.capped = True
                self._emit(result("core.runner", "core", ne,
                                  f"Límite de {self.max_entities} entidades alcanzado: "
                                  "el resto se registra pero no se investiga",
                                  severity=Sev.INFO,
                                  note="Sube max_entities en config.yaml si necesitas más alcance."))
            return
        self.counts["expanded"] += 1
        nxt.append(ne)

    # ── ejecución ────────────────────────────────────────────────────────
    def _emit(self, res: Result) -> None:
        if res.kind == "error" and DEGRADED.search(res.title) and not res.title.startswith("error:"):
            key = (res.module, re.sub(r"\d+", "N", res.title))
            if key in self._skipped:
                return
            self._skipped.add(key)
            res.kind, res.severity = "data", Sev.INFO
            res.title = f"skipped: {res.title}"
            res.note = res.note or "Fuente externa no disponible en este momento; el resto del análisis continúa."
        self.counts["results"] += 1
        if res.kind == "error":
            self.counts["errors"] += 1
        self.reporter.emit(res)

    async def _call(self, mod, ent: Entity) -> list[Result]:
        async with self.sem:
            label = f"{mod.id} → {ent.value}"
            self.status["running"] += 1
            self.current.add(label)
            try:
                out = await asyncio.wait_for(mod.handler(ent, self.http, self.cfg),
                                             timeout=self.module_timeout)
                got = [r for r in (out or []) if isinstance(r, Result)]
                for r in got:
                    if not r.source and (ds := default_source(mod.id, ent)):
                        r.source, r.source_kind = ds
                return got
            except TimeoutError:
                return [result(mod.id, mod.category, ent,
                               f"tiempo agotado ({self.module_timeout:.0f}s)", kind="error")]
            except FetchError as exc:
                return [result(mod.id, mod.category, ent, f"sin conexión: {exc}"[:200],
                               kind="error")]
            except Exception as exc:  # noqa: BLE001
                return [result(mod.id, mod.category, ent,
                               f"error: {type(exc).__name__}: {exc}"[:200], kind="error")]
            finally:
                self.status["running"] -= 1
                self.status["done"] += 1
                self.current.discard(label)

    async def _task(self, mod, ent: Entity, d: int, max_depth: int, recurse: bool,
                    nxt: list[Entity]) -> None:
        results = await self._call(mod, ent)
        for res in results:
            if res.kind == "entity":
                ne = Entity.maybe(res.entity.type, res.entity.value, depth=d + 1,
                                  parent=ent.key, source=res.module)
                if ne is None:
                    continue
                res.entity = ne
                self._emit(res)
                self._enqueue(ne, explicit=res.module not in COHOSTED, src=res.module, depth=d,
                              max_depth=max_depth, recurse=recurse, nxt=nxt)
                continue
            if res.kind == "finding":
                self.graph.add_finding(res)
            self._emit(res)
            if (res.kind in ("data", "finding") and recurse and self.cfg.get("harvest", True)
                    and d < max_depth and res.module in HARVEST_FROM):
                text = f"{res.title} {res.data}"
                if len(text) > 50_000:
                    continue
                for ne in harvest(text, res.source or res.module, ent, d + 1):
                    if self._expandable(ne, explicit=False):
                        self._enqueue(ne, explicit=False, src="harvest", depth=d,
                                      max_depth=max_depth, recurse=recurse, nxt=nxt)

    async def run(self, seeds: list[Entity], *, categories=None, only=None,
                  depth: int = 1, safe: bool = True, keys: set[str] | None = None,
                  recurse: bool = True) -> None:
        self._set_roots(seeds)
        level: list[Entity] = []
        for s in seeds:
            if s.key not in self.visited:
                self.visited.add(s.key)
                self.graph.add_entity(s, "seed")
                level.append(s)

        d = 0
        while level:
            self.status["level"] = d
            nxt: list[Entity] = []
            jobs = []
            for ent in level:
                for mod in select(ent.type, categories=categories, only=only, safe=safe,
                                  keys=keys, depth=d):
                    jobs.append(self._task(mod, ent, d, depth, recurse, nxt))
            self.counts["modules"] += len(jobs)
            self.status["total"] += len(jobs)
            if jobs:
                left = None
                if self.max_seconds:
                    left = self.max_seconds - (time.time() - self.started)
                try:
                    if left is not None and left <= 0:
                        raise TimeoutError
                    await asyncio.wait_for(asyncio.gather(*jobs), left)
                except TimeoutError:
                    self._emit(result("core.runner", "core", level[0],
                                      f"Presupuesto de tiempo ({self.max_seconds:.0f}s) agotado: "
                                      "informe con lo obtenido hasta ahora",
                                      note="Sube max_seconds en config.yaml para analizar más a fondo."))
                    break
            level = nxt
            d += 1
            if not recurse or d > depth:
                break
