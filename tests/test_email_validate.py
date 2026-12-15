"""email.validate: el alias del local-part es inferido (derived), con confianza 65 y fuente válida."""
from __future__ import annotations

import asyncio

import pytest

from osint.core.models import E, Entity
from osint.core.pivotes import Pivotes
from osint.core.util import ROLE_ACCOUNTS, is_role_account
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



@pytest.mark.parametrize("local", ["info", "admin", "soporte", "Info", "info+ventas", "no_reply",
                                   "no-reply", "noreply", "ayuda", "facturacion"])
def test_locals_genericos_no_son_persona(local):
    assert is_role_account(local)


@pytest.mark.parametrize("local", ["karl.garcia", "ana_maria", "juan+news", "infoana"])
def test_locals_de_persona_no_son_rol(local):
    assert not is_role_account(local)


def test_lista_de_roles_vive_en_util_y_cubre_lo_pedido():
    assert {"info", "admin", "soporte", "support", "contacto"} <= ROLE_ACCOUNTS


def test_info_con_etiqueta_no_genera_alias(monkeypatch):
    out = _run("info+x@ejemplo.com", monkeypatch)
    assert not [r for r in out if r.kind == "entity" and r.entity.type is E.USERNAME]
