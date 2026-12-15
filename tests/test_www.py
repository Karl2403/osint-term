"""Regresión: Entity conserva www. en value; key, raíz y alcance lo ignoran."""
from __future__ import annotations

from osint.core.models import E, Entity
from osint.core.runner import Runner, default_source
from osint.core.util import base_domain, in_scope


def test_value_conserva_www_y_guarda_host_original():
    e = Entity(E.DOMAIN, "WWW.Cliente.com.")
    assert e.value == "www.cliente.com"
    assert e.meta["host_original"] == "www.cliente.com"


def test_key_es_la_misma_con_y_sin_www():
    a, b = Entity(E.DOMAIN, "www.cliente.com"), Entity(E.DOMAIN, "cliente.com")
    assert a.key == b.key == "domain:cliente.com"
    assert a.value != b.value


def test_subdominio_con_www_en_medio_conserva_su_clave():
    assert Entity(E.DOMAIN, "a.www.cliente.com").key == "domain:a.www.cliente.com"


def test_base_domain_e_in_scope_ignoran_www():
    assert base_domain("www.cliente.com") == base_domain("cliente.com") == "cliente.com"
    assert base_domain("www.ejemplo.co.uk") == "ejemplo.co.uk"
    assert in_scope("a.www.cliente.com", {"cliente.com"})
    assert in_scope("www.cliente.com", {"cliente.com"})
    assert in_scope("cliente.com", {"www.cliente.com"})
    assert not in_scope("otrocliente.com", {"cliente.com"})


def test_mismo_root_desde_www_y_sin_www():
    r1, r2 = Runner({}, None, None, None), Runner({}, None, None, None)
    r1._set_roots([Entity(E.DOMAIN, "www.cliente.com")])
    r2._set_roots([Entity(E.DOMAIN, "cliente.com")])
    assert r1.roots == r2.roots == {"cliente.com"}


def test_default_source_usa_el_host_original():
    assert default_source("web.headers", Entity(E.DOMAIN, "www.cliente.com")) == (
        "https://www.cliente.com/", "url")
    assert default_source("web.headers", Entity(E.DOMAIN, "cliente.com")) == (
        "https://cliente.com/", "url")
