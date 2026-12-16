"""Etapa 4 v1 de osint.face: nombre, entidad person, filtro y pivotes (sin red)."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

pytest.importorskip("cv2")

from osint import face
from osint import face_pivot as fp
from osint.core.models import E, Entity

ROOT = Path(__file__).resolve().parent.parent
FIX = ROOT / "fixtures"
DDG = 'https://lite.duckduckgo.com/lite/?q=%22Angela%20Merkel%22'
DDG_HTML = ("<table><tr><td><a rel='nofollow' href='https://de.wikipedia.org/wiki/Angela_Merkel' "
            "class='result-link'>Angela Merkel – Wikipedia</a></td></tr>"
            "<tr><td class='result-snippet'>Bundeskanzlerin 2005-2021</td></tr></table>")


@pytest.fixture
def known(tmp_path):
    p = tmp_path / "personas_conocidas.json"
    p.write_text(json.dumps({"personas": [{"nombre": "Angela Merkel", "wikidata": "Q567"}]}))
    return p


@pytest.fixture
def no_net(monkeypatch):
    calls = []

    def boom(url, **kw):
        calls.append(url)
        raise AssertionError(f"petición de red inesperada: {url}")
    monkeypatch.setattr(face, "fetch", boom)
    return calls


def test_extract_name_tineye():
    names = fp.extract_name((FIX / "raw_tineye.json").read_text())
    assert names[0][0] == "Angela Merkel"
    assert {f for n, f in names if n == "Angela Merkel"} >= {"tineye:title", "tineye:url"}


def test_extract_name_yandex():
    names = fp.extract_name((FIX / "raw_yandex.html").read_text())
    assert names[0] == ("Angela Merkel", "yandex:title")


def test_extract_name_meta_y_encabezados():
    page = ("<html><head><title>Perfil | Sitio</title>"
            "<meta property='og:title' content='Ada Lovelace - Biografía'>"
            "<meta property='og:description' content='Vida de Ada Lovelace'></head>"
            "<body><h1>Ada Lovelace</h1></body></html>")
    got = fp.extract_name(page)
    assert {f for n, f in got if n == "Ada Lovelace"} == {"og:title", "og:description", "h1"}
    assert fp.extract_name("") == [] and fp.extract_name("<<<roto") == []


def test_build_person_entidad_y_aristas():
    p = fp.build_person((FIX / "raw_tineye.json").read_text(), "https://tineye.com/")
    assert p.type is E.PERSON and p.value == "Angela Merkel" and p.meta["candidata"]
    edges = p.meta["aristas"]
    wiki = "https://en.wikipedia.org/wiki/Angela_Merkel"
    assert any(e["tipo"] == "appears_in" and e["a"] == wiki for e in edges)
    assert any(e["tipo"] == "same_as" and e["a"] == wiki for e in edges)
    assert all(e["de"] == "person:Angela Merkel" and e["justificacion"] for e in edges)


def test_filtro_figura_publica_apagado_por_defecto(known, no_net):
    """Por defecto se pivota cualquier nombre candidato: ver docs/decisiones/0008."""
    assert fp.is_known_person("angela  MERKEL", path=known)
    assert not fp.is_known_person("Arnaud Francois", path=known)
    cfg = {"depth": 2, "known_path": known, "offline": True}
    jobs = fp.enqueue_pivots(Entity(E.PERSON, "Arnaud Francois", depth=1), cfg)
    assert jobs and all(j["entidad"].value == "Arnaud Francois" for j in jobs)
    assert "person:Arnaud Francois" not in cfg["cobertura"]


def test_filtro_figura_publica_opt_in(known, no_net):
    cfg = {"depth": 2, "known_path": known, "offline": True, "exigir_figura_publica": True}
    assert fp.enqueue_pivots(Entity(E.PERSON, "Arnaud Francois", depth=1), cfg) == []
    assert cfg["cobertura"]["person:Arnaud Francois"] == {"estado": "skipped",
                                                          "motivo": fp.NOT_PUBLIC}
    cfg2 = {"depth": 2, "known_path": known, "offline": True, "exigir_figura_publica": True,
            "refresh_known": False}
    assert fp.enqueue_pivots(Entity(E.PERSON, "Angela Merkel", depth=1), cfg2) != []


def test_depth_y_budget(known, no_net):
    ent = Entity(E.PERSON, "Angela Merkel", depth=1)
    cfg = {"depth": 1, "known_path": known, "offline": True}
    assert fp.enqueue_pivots(ent, cfg) == [] and "profundidad" in cfg["cobertura"][ent.key]["motivo"]
    cfg = {"depth": 2, "budget": 0, "known_path": known, "offline": True}
    assert fp.enqueue_pivots(ent, cfg) == []
    assert any("budget" in c["motivo"] for c in cfg["cobertura"].values())


def test_pivote_con_crudo_guardado_cero_peticiones(tmp_path, known, no_net):
    raw = tmp_path / "raw"
    raw.mkdir()
    (raw / f"{hashlib.sha1(DDG.encode()).hexdigest()}.html").write_text(DDG_HTML)
    cfg = {"depth": 2, "known_path": known, "raw_dir": raw, "offline": False,
           "refresh_known": False}
    jobs = fp.enqueue_pivots(Entity(E.PERSON, "Angela Merkel", depth=1), cfg)
    assert "person.search" in [j["modulo"] for j in jobs]
    found = fp.run_pivots(next(j for j in jobs if j["modulo"] == "person.search"))
    assert any(h["source"] == "https://de.wikipedia.org/wiki/Angela_Merkel" for h in found)
    cob = cfg["cobertura"]["person.search → Angela Merkel"]
    assert cob["estado"] == "used" and cob["peticiones_red"] == 0 and cob["desde_crudo"] == 1
    assert no_net == []


def test_cfg_siempre_trae_keys_para_los_modulos(monkeypatch, known, no_net):
    """Bug real (2026-12-16): person.public (y cualquier módulo con requires_keys) hacía
    cfg["keys"][...] y reventaba con KeyError al pivotar, porque _cfg() no ponía "keys"."""
    monkeypatch.setattr(fp, "load_modules", lambda: None)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    cfg = fp._cfg({"offline": True})
    assert cfg["keys"] == {} or "github" not in cfg["keys"]
    assert isinstance(cfg["keys"], dict)


def test_run_pivots_nunca_lanza(known):
    assert fp.run_pivots({"id": "x", "modulo": "no.existe", "entidad": None}) == []
    cfg = {"cobertura": {}}
    assert fp.run_pivots({"id": "x", "modulo": "no.existe", "config": cfg}) == []
    assert cfg["cobertura"]["x"]["estado"] == "skipped"


def test_dos_personas_no_se_cae(tmp_path, monkeypatch, no_net, capsys):
    monkeypatch.setattr(face, "manual_links", lambda p: [])
    rc = face.main([str(FIX / "dos_personas.jpg"), "--out", str(tmp_path),
                    "--depth", "2", "--budget", "20", "--offline"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["persona"] is None
    assert out["pivotes"]["cobertura"]["persona"]["estado"] == "skipped"
