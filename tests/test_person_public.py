"""person.public: parsers puros contra respuestas reales guardadas en fixtures/person."""
from __future__ import annotations

import json
from pathlib import Path

from osint.core.runner import COHOSTED
from osint.modules.person import public as p

FX = Path(__file__).resolve().parents[1] / "fixtures" / "person"


def load(n):
    return json.loads((FX / n).read_text(encoding="utf-8"))


def test_wikipedia_filtra_por_nombre():
    rows = p.parse_wikipedia(load("wikipedia.json"), "Linus Torvalds", "en")
    assert rows and rows[0]["titulo"] == "Linus Torvalds"
    assert rows[0]["url"] == "https://en.wikipedia.org/wiki/Linus_Torvalds"
    assert all("torvalds" in r["titulo"].casefold() for r in rows)
    assert "<span" not in rows[0]["extracto"]


def test_wikidata():
    rows = p.parse_wikidata(load("wikidata.json"), "Linus Torvalds")
    assert rows[0]["id"] == "Q34253" and rows[0]["descripcion"]


def test_openalex():
    rows = p.parse_openalex(load("openalex.json"), "Linus Torvalds")
    assert rows and rows[0]["instituciones"] == ["Linux Foundation"]
    assert p.parse_openalex(load("openalex.json"), "Nombre Inexistente") == []


def test_orcid_vacio_y_github():
    assert p.parse_orcid(load("orcid.json"), "Linus Torvalds") == []
    users = p.parse_github(load("github.json"))
    assert users and users[0]["usuario"] == "torvalds"


def test_cohosted_no_se_expande():
    assert {"ip.internetdb", "ip.shodan", "ip.censys"} <= COHOSTED


def test_modulos_registrados():
    from osint.core.registry import REGISTRY, load_modules
    load_modules()
    assert "person.public" in REGISTRY and "media.faces" in REGISTRY
