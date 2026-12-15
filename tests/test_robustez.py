"""Degradación de fuentes externas y presupuesto de tiempo del runner."""
from __future__ import annotations

import asyncio

from osint.core.graph import Graph
from osint.core.models import E, Entity, result
from osint.core.registry import module
from osint.core.runner import Runner


class Sink:
    def __init__(self):
        self.rows = []

    def emit(self, r):
        self.rows.append(r)


def _run(cfg, seeds, **kw):
    sink = Sink()
    asyncio.run(Runner(cfg, None, Graph(), sink).run(seeds, **kw))
    return sink.rows


def test_fallo_externo_pasa_a_skipped_una_sola_vez():
    @module("caido", "zz", (E.EMAIL,), "prueba")
    async def caido(ent, http, cfg):
        return [result("zz.caido", "zz", ent, "Servicio no disponible (HTTP 429)", kind="error"),
                result("zz.caido", "zz", ent, "Servicio no disponible (HTTP 503)", kind="error")]

    rows = _run({"concurrency": 2}, [Entity(E.EMAIL, "a@b.es")], only={"zz.caido"}, depth=0)
    assert len(rows) == 1 and rows[0].kind == "data" and rows[0].title.startswith("skipped:")


def test_excepcion_real_sigue_siendo_error():
    @module("roto", "zz", (E.EMAIL,), "prueba")
    async def roto(ent, http, cfg):
        raise KeyError("x")

    rows = _run({"concurrency": 2}, [Entity(E.EMAIL, "a@b.es")], only={"zz.roto"}, depth=0)
    assert rows[0].kind == "error" and rows[0].title.startswith("error:")


def test_presupuesto_de_tiempo_corta_y_avisa():
    @module("lento", "zz", (E.EMAIL,), "prueba")
    async def lento(ent, http, cfg):
        await asyncio.sleep(30)
        return []

    rows = _run({"concurrency": 2, "max_seconds": 0.5}, [Entity(E.EMAIL, "a@b.es")],
                only={"zz.lento"}, depth=0)
    assert any("Presupuesto de tiempo" in r.title for r in rows)
