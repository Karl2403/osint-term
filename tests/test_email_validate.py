"""email.validate: el alias del local-part es inferido (derived), con confianza 65 y fuente válida."""
from __future__ import annotations

import asyncio

from osint.core.models import E, Entity
from osint.core.pivotes import Pivotes
from osint.modules.email import validate


def _run(valor: str, monkeypatch, mx=("mx.ejemplo.com",)):
    async def fake(domain, rtype):
        return list(mx)
    monkeypatch.setattr(validate, "query", fake)
    return asyncio.run(validate.run(Entity(E.EMAIL, valor), None, {}))


def test_alias_derivado_con_confianza_65_y_origen_en_un_hallazgo(monkeypatch):
    out = _run("karl.garcia@ejemplo.com", monkeypatch)
    alias = next(r for r in out if r.kind == "entity" and r.entity.type is E.USERNAME)
    assert alias.confidence == 65 and alias.source_kind == "derived"
    base = out[0]
    assert base.kind == "finding" and alias.source == f"finding:{base.id}"


def test_el_alias_pasa_el_umbral_del_pivote(monkeypatch):
    out = _run("karl.garcia@ejemplo.com", monkeypatch)
    alias = next(r for r in out if r.entity.type is E.USERNAME)
    d = Pivotes.cargar().decidir("email.validate", "email", "username", alias.confidence, 0,
                                 permitir_activo=False)
    assert d.expande


def test_cuenta_de_rol_no_genera_alias(monkeypatch):
    out = _run("info@ejemplo.com", monkeypatch)
    assert not [r for r in out if r.kind == "entity" and r.entity.type is E.USERNAME]
