"""Registro de módulos por decorador + selección por tipo de entidad."""
from __future__ import annotations

import importlib
import pkgutil
from collections import defaultdict
from collections.abc import Callable, Coroutine
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .models import E

Handler = Callable[..., Coroutine[Any, Any, list]]


@dataclass(slots=True)
class Module:
    name: str
    category: str
    targets: tuple[E, ...]
    handler: Handler
    description: str = ""
    passive: bool = True
    requires_keys: tuple[str, ...] = ()
    args: dict[str, dict[str, Any]] = field(default_factory=dict)
    default_on: bool = True
    max_depth: int | None = None   # None = cualquier profundidad; 0 = solo la semilla
    experimental: bool = False     # resultados sin validar contra la fuente real (se avisa en catálogo e informe)
    experimental_motivo: str = ""

    @property
    def id(self) -> str:
        return f"{self.category}.{self.name}"


REGISTRY: dict[str, Module] = {}
_BY_TARGET: dict[E, list[Module]] = defaultdict(list)


def module(name: str, category: str, targets: tuple[E, ...], description: str = "",
           *, passive: bool = True, requires_keys: tuple[str, ...] = (),
           args: dict[str, dict[str, Any]] | None = None,
           default_on: bool = True, max_depth: int | None = None,
           experimental: bool = False, experimental_motivo: str = "") -> Callable[[Handler], Handler]:
    def deco(fn: Handler) -> Handler:
        m = Module(name, category, targets, fn, description, passive,
                   requires_keys, args or {}, default_on, max_depth, experimental, experimental_motivo)
        if m.id in REGISTRY:
            for t in REGISTRY[m.id].targets:
                _BY_TARGET[t] = [x for x in _BY_TARGET[t] if x.id != m.id]
        REGISTRY[m.id] = m
        for t in targets:
            _BY_TARGET[t].append(m)
        return fn
    return deco


_LOADED = False


def load_modules() -> list[str]:
    """Importa todos los módulos de osint.modules. Devuelve los que fallaron."""
    global _LOADED
    failed: list[str] = []
    if _LOADED:
        return failed
    pkg = Path(__file__).resolve().parents[1] / "modules"
    for info in pkgutil.walk_packages([str(pkg)], "osint.modules.",
                                      onerror=lambda n: failed.append(n)):
        try:
            importlib.import_module(info.name)
        except Exception as exc:  # noqa: BLE001
            failed.append(f"{info.name}: {exc}")
    _LOADED = True
    return failed


def select(entity_type: E, *, categories: set[str] | None = None,
           only: set[str] | None = None, safe: bool = True,
           keys: set[str] | None = None, depth: int = 0) -> list[Module]:
    out = []
    for m in _BY_TARGET.get(entity_type, []):
        if only and m.id not in only and m.category not in only:
            continue
        if categories and m.category not in categories:
            continue
        if safe and not m.passive:
            continue
        if keys is not None and any(k not in keys for k in m.requires_keys):
            continue
        if m.max_depth is not None and depth > m.max_depth:
            continue
        out.append(m)
    return out


def skipped(entity_type: E, *, categories: set[str] | None = None, safe: bool = True,
            keys: set[str] | None = None) -> dict[str, str]:
    """Módulos aplicables que no se ejecutarán, con el motivo."""
    out: dict[str, str] = {}
    for m in _BY_TARGET.get(entity_type, []):
        if categories and m.category not in categories:
            continue
        if safe and not m.passive:
            out[m.id] = "activo (usa intensidad Profunda)"
        elif keys is not None and any(k not in keys for k in m.requires_keys):
            out[m.id] = "requiere clave: " + ", ".join(m.requires_keys)
    return out


def catalogue() -> dict[str, list[Module]]:
    cat: dict[str, list[Module]] = defaultdict(list)
    for m in REGISTRY.values():
        cat[m.category].append(m)
    return {k: sorted(v, key=lambda m: m.name) for k, v in sorted(cat.items())}
