"""Motor de pivote declarativo: carga y valida ``data/pivotes.yaml`` y decide qué hacer con una
entidad descubierta. No conoce el runner: recibe datos y devuelve una ``Decision``."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from .models import E

RUTA = Path(__file__).resolve().parents[1] / "data" / "pivotes.yaml"
ACCIONES = ("expandir", "grafo", "cosechar")
UMBRAL_DEFECTO = 60
CAMPOS = ("origen_tipo", "modulo", "destino_tipo", "accion", "confianza_minima", "coste",
          "profundidad_maxima", "activo")


@dataclass(frozen=True, slots=True)
class Regla:
    origen_tipo: str
    modulo: str
    destino_tipos: tuple[str, ...]
    accion: str
    confianza_minima: int
    coste: int
    profundidad_maxima: int
    activo: bool


@dataclass(frozen=True, slots=True)
class Decision:
    """accion: expandir | grafo | sin_regla | bajo_umbral | profundidad | activo_no_permitido."""
    accion: str
    regla: Regla | None
    coste: int
    motivo: str

    @property
    def expande(self) -> bool:
        return self.accion == "expandir"


def _regla(raw: dict[str, Any], n: int) -> Regla:
    falta = [c for c in CAMPOS if c not in raw]
    if falta:
        raise ValueError(f"regla {n}: faltan campos {falta}")
    tipos = {t.value for t in E}
    dest = raw["destino_tipo"]
    destinos = tuple(dest) if isinstance(dest, list) else (dest,)
    if "*" in destinos:
        raise ValueError(f"regla {n}: destino_tipo no admite comodín; lista los tipos")
    for t in (raw["origen_tipo"], *destinos):
        if t not in tipos:
            raise ValueError(f"regla {n}: tipo desconocido {t!r}")
    if raw["accion"] not in ACCIONES:
        raise ValueError(f"regla {n}: acción desconocida {raw['accion']!r}")
    if raw["accion"] != "cosechar" and len(destinos) != 1:
        raise ValueError(f"regla {n}: {raw['accion']} admite un único destino_tipo")
    if not 0 <= int(raw["confianza_minima"]) <= 100:
        raise ValueError(f"regla {n}: confianza_minima fuera de 0-100")
    if int(raw["coste"]) < 0 or int(raw["profundidad_maxima"]) < 0:
        raise ValueError(f"regla {n}: coste y profundidad_maxima no pueden ser negativos")
    if raw["activo"] and int(raw["coste"]) <= 0:
        raise ValueError(f"regla {n} ({raw['modulo']}): una regla activa necesita coste > 0")
    return Regla(raw["origen_tipo"], raw["modulo"], destinos, raw["accion"],
                 int(raw["confianza_minima"]), int(raw["coste"]), int(raw["profundidad_maxima"]),
                 bool(raw["activo"]))


class Pivotes:
    def __init__(self, reglas: list[Regla], umbral: int = UMBRAL_DEFECTO) -> None:
        self.reglas = reglas
        self.umbral = umbral
        self.avisos: list[str] = []

    @classmethod
    def cargar(cls, ruta: Path | None = None, umbral: int = UMBRAL_DEFECTO) -> Pivotes:
        doc = yaml.safe_load((ruta or RUTA).read_text(encoding="utf-8")) or {}
        if not isinstance(doc, dict):
            raise TypeError("pivotes.yaml: el documento debe ser un mapa con `version` y `reglas`")
        if doc.get("version") != 1:
            raise ValueError(f"pivotes.yaml: versión no soportada {doc.get('version')!r}")
        reglas = [_regla(r, i) for i, r in enumerate(doc.get("reglas") or [], 1)]
        visto: dict[tuple[str, str, str, str], int] = {}
        for i, r in enumerate(reglas, 1):
            for d in r.destino_tipos:
                clave = (r.origen_tipo, r.modulo, d, r.accion)
                if clave in visto:
                    raise ValueError(f"regla {i} duplica a la {visto[clave]}: "
                                     f"{r.modulo} {r.origen_tipo} → {d} ({r.accion})")
                visto[clave] = i
        return cls(reglas, umbral)

    @classmethod
    def cargar_seguro(cls, ruta: Path | None = None, umbral: int = UMBRAL_DEFECTO) -> Pivotes:
        """Como ``cargar`` pero nunca lanza: un fichero ilegible o inválido deja el motor sin reglas
        y el motivo en ``avisos`` (el runner lo emite como ``core.pivote``)."""
        try:
            return cls.cargar(ruta, umbral)
        except (ValueError, TypeError, KeyError, yaml.YAMLError, OSError) as exc:
            motivo = str(exc).splitlines()[0] if str(exc) else type(exc).__name__
            p = cls([], umbral)
            p.avisos.append(f"pivotes.yaml no se pudo cargar ({type(exc).__name__}: {motivo}); "
                            "el análisis sigue sin pivotes")
            return p

    def buscar(self, modulo: str, origen: str, destino: str) -> Regla | None:
        for r in self.reglas:
            if (r.modulo == modulo and r.origen_tipo == origen and destino in r.destino_tipos
                    and r.accion != "cosechar"):
                return r
        return None

    def cosecha(self, modulo: str, origen: str) -> Regla | None:
        return next((r for r in self.reglas if r.accion == "cosechar" and r.modulo == modulo
                     and r.origen_tipo == origen), None)

    def decidir(self, modulo: str, origen: str, destino: str, confianza: int, profundidad: int,
                *, permitir_activo: bool) -> Decision:
        """``profundidad`` es el nivel de la entidad sobre la que corrió el módulo (0 = semilla)."""
        r = self.buscar(modulo, origen, destino)
        if r is None:
            return Decision("sin_regla", None, 0, f"sin regla para {modulo} → {destino}")
        if r.accion == "grafo":
            return Decision("grafo", r, 0, "se registra en el grafo y no se expande")
        if r.activo and not permitir_activo:
            return Decision("activo_no_permitido", r, 0, "regla de módulo activo sin permiso")
        efectiva = min(confianza, r.confianza_minima)
        if efectiva < self.umbral:
            return Decision("bajo_umbral", r, 0,
                            f"confianza {efectiva} < umbral {self.umbral} "
                            f"(resultado {confianza}, regla {r.confianza_minima})")
        if profundidad > r.profundidad_maxima:
            return Decision("profundidad", r, 0,
                            f"nivel {profundidad} > profundidad_maxima {r.profundidad_maxima}")
        return Decision("expandir", r, r.coste, "regla aplicable")
