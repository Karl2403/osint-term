"""Etapa 2 de osint.face: motor de consenso, fetch y cobertura (sin red)."""
from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

pytest.importorskip("cv2")

from osint import face

FIX = Path(__file__).resolve().parent.parent / "fixtures" / "dos_personas.jpg"


def m(provider, url, score=0.9, **kw):
    return {"provider": provider, "match_url": url + "/img.jpg", "source_page": url,
            "thumbnail_url": "", "score": score, "title": kw.pop("title", ""),
            "retrieved_at": "2026-12-10T00:00:00+00:00", **kw}


# ── consenso ───────────────────────────────────────────────────────────
def test_dos_proveedores_suben_a_alta():
    cl = face.consensus([m("a", "https://ej.com/p/1"), m("b", "https://www.ej.com/p/1/")])
    assert len(cl) == 1 and cl[0]["banda"] == "alta"
    assert cl[0]["proveedores"] == ["a", "b"]
    assert len(cl[0]["paginas"]) == 1


def test_un_solo_proveedor_queda_en_baja():
    cl = face.consensus([m("a", "https://solo.org/x", score=0.99)])
    assert cl[0]["banda"] == "baja"
    assert cl[0]["paginas"][0]["banda_score"] == "alta"


def test_url_duplicada_se_colapsa():
    urls = ["https://ej.com/p?b=2&a=1", "https://EJ.com/p/?a=1&b=2&utm_source=x",
            "https://ej.com/p?a=1&b=2#frag"]
    cl = face.consensus([m("a", u) for u in urls])
    assert len(cl) == 1 and len(cl[0]["paginas"]) == 1
    assert cl[0]["banda"] == "baja"


def test_agrupa_por_dominio_y_pagina():
    cl = face.consensus([m("a", "https://ej.com/1"), m("a", "https://ej.com/2"),
                         m("b", "https://otro.net/1")])
    by = {c["dominio"]: c for c in cl}
    assert len(by["ej.com"]["paginas"]) == 2 and len(by["otro.net"]["paginas"]) == 1


def test_phash_colapsa_miniaturas_casi_iguales():
    img = FIX.read_bytes()
    ph = face.phash(img)
    assert ph and face.phash(b"no imagen") is None
    near = format(int(ph, 16) ^ 0b11, "016x")          # 2 bits de diferencia
    cl = face.consensus([m("a", "https://ej.com/1", thumbnail_phash=ph),
                         m("b", "https://ej.com/2", thumbnail_phash=near)])
    assert len(cl[0]["paginas"]) == 1 and cl[0]["banda"] == "alta"


def test_norm_score_y_bandas():
    assert face.norm_score(0.85) == 85 and face.norm_score(None) == 50
    assert face.norm_score(140) == 100 and face.norm_score(-3) == 0
    assert [face.band(x) for x in (90, 60, 10)] == ["alta", "media", "baja"]


# ── fetch ──────────────────────────────────────────────────────────────
def _client(handler):
    return httpx.Client(transport=httpx.MockTransport(handler))


def test_fetch_reintenta_solo_429_y_5xx(tmp_path):
    calls = []

    def h(req):
        calls.append(1)
        return httpx.Response(503 if len(calls) < 3 else 200, text="ok")
    st, body = face.fetch("https://x.test/", client=_client(h), raw_dir=tmp_path,
                          sleep=lambda s: None)
    assert (st, body, len(calls)) == (200, "ok", 3)
    assert len(list(tmp_path.glob("*.html"))) == 1


def test_fetch_no_reintenta_403(tmp_path):
    calls = []

    def h(req):
        calls.append(1)
        return httpx.Response(403, text="captcha")
    st, body = face.fetch("https://x.test/", client=_client(h), raw_dir=tmp_path,
                          sleep=lambda s: None)
    assert st == 403 and len(calls) == 1
    with pytest.raises(face.Skipped, match="captcha"):
        face.check_fetch(st, body)


def test_fetch_sin_red(tmp_path):
    def h(req):
        raise httpx.ConnectError("sin red")
    st, body = face.fetch("https://x.test/", client=_client(h), raw_dir=tmp_path)
    assert st == 0
    with pytest.raises(face.Skipped, match="red"):
        face.check_fetch(st, body)


# ── cobertura y job ────────────────────────────────────────────────────
class _Fake:
    def __init__(self, name, out=None, exc=None):
        self.name, self.out, self.exc = name, out or [], exc

    def search(self, crop, full):
        if self.exc:
            raise self.exc
        return [dict(x) for x in self.out]


def test_proveedores_caidos_dejan_job_partial(monkeypatch):
    monkeypatch.setattr(face, "PROVIDERS", {
        "uno": _Fake("uno", exc=face.Skipped("red: ConnectError")),
        "dos": _Fake("dos", exc=RuntimeError("boom")),
    })
    res = face.search(b"", b"", ["uno", "dos", "inexistente"])
    assert res["estado"] == "partial" and res["clusters"] == []
    assert {v["estado"] for v in res["cobertura"].values()} == {"skipped"}
    assert res["cobertura"]["uno"]["motivo"].startswith("red")
    assert "RuntimeError" in res["cobertura"]["dos"]["motivo"]


def test_proveedores_ok_dan_clusters(monkeypatch):
    monkeypatch.setattr(face, "PROVIDERS", {
        "a": _Fake("a", [m("a", "https://ej.com/1")]),
        "b": _Fake("b", [m("b", "https://ej.com/1")]),
    })
    res = face.search(b"", b"", ["a", "b"])
    assert res["estado"] == "ok" and res["clusters"][0]["banda"] == "alta"
    assert res["cobertura"]["a"] == {"estado": "used", "coincidencias": 1}


def test_cli_escribe_informe_con_cobertura(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(face, "PROVIDERS", {})  # sin red: ningún proveedor real
    assert face.main([str(FIX), "--out", str(tmp_path), "--providers", "yandex,search4faces"]) == 0
    rep = json.loads((tmp_path / "informe.json").read_text())
    assert rep["estado"] == "partial"
    assert set(rep["cobertura"]) == {"yandex", "search4faces"}
    assert rep["busqueda_inversa_manual"]


RAW_YANDEX = FIX.parent / "raw_yandex.html"


@pytest.mark.skipif(not RAW_YANDEX.exists(), reason="sin fixtures/raw_yandex.html")
def test_parse_yandex_contra_fixture_real():
    got = face.parse_yandex(RAW_YANDEX.read_text(encoding="utf-8"))
    assert len(got) > 10
    for x in got:
        assert x["provider"] == "yandex"
        assert x["source_page"].startswith("http")
        assert x["thumbnail_url"].startswith("https://")
        assert x["score"] is None
        assert set(x) >= {"match_url", "title"}
    assert any(x["match_url"].startswith("http") for x in got)


def test_parse_yandex_sin_resultados_devuelve_vacio():
    assert face.parse_yandex("") == []
    assert face.parse_yandex("<html><title>Yandex Images</title></html>") == []


def test_yandex_registrado():
    assert "yandex" in face.PROVIDERS and face.PROVIDERS["yandex"].name == "yandex"


RAW_TINEYE = FIX.parent / "raw_tineye.json"


@pytest.mark.skipif(not RAW_TINEYE.exists(), reason="sin fixtures/raw_tineye.json")
def test_parse_tineye_contra_fixture_real():
    got = face.parse_tineye(RAW_TINEYE.read_text(encoding="utf-8"))
    assert got
    for x in got:
        assert x["provider"] == "tineye"
        assert x["source_page"].startswith("http") and x["match_url"].startswith("http")
        assert x["thumbnail_url"].startswith("https://")
        assert isinstance(x["score"], float)


def test_parse_tineye_respuesta_invalida_devuelve_vacio():
    assert face.parse_tineye("") == []
    assert face.parse_tineye("<html>captcha</html>") == []
    assert face.parse_tineye('{"matches": []}') == []


@pytest.mark.skipif(not (RAW_YANDEX.exists() and RAW_TINEYE.exists()), reason="faltan fixtures crudas")
def test_consenso_con_fixtures_reales_de_dos_proveedores():
    ms = face.parse_yandex(RAW_YANDEX.read_text(encoding="utf-8")) + \
        face.parse_tineye(RAW_TINEYE.read_text(encoding="utf-8"))
    cl = face.consensus(ms)
    altas = [c for c in cl if c["banda"] == "alta"]
    assert altas and all(c["proveedores"] == ["tineye", "yandex"] for c in altas)
    bandas = [c["banda"] for c in cl]
    assert bandas == sorted(bandas, key=lambda b: b != "alta")
    # repetir los mismos matches no crea páginas nuevas: dedupe por URL canónica
    assert sum(len(c["paginas"]) for c in face.consensus(ms + ms)) == sum(len(c["paginas"]) for c in cl)


def test_tineye_registrado():
    assert face.PROVIDERS["tineye"].name == "tineye"


# ── etapa 3: proveedores con key ───────────────────────────────────────
KEYS = ("BING_KEY", "SERPAPI_KEY", "PIMEYES_KEY", "FACECHECK_KEY", "LENSO_KEY")


@pytest.fixture
def sin_keys(monkeypatch, tmp_path):
    for k in KEYS:
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setattr(face, "ENV_FILE", tmp_path / ".env")  # .env vacío / inexistente

    def no_red(*a, **kw):
        raise AssertionError("un proveedor sin key no debe salir a la red")
    monkeypatch.setattr(face, "fetch", no_red)


@pytest.mark.parametrize("name", ["bing", "google_lens", "pimeyes", "facecheck", "lenso"])
def test_sin_key_queda_skipped_y_el_job_sigue(sin_keys, name):
    res = face.search(b"x", b"x", [name])
    assert res["cobertura"][name] == {"estado": "skipped", "motivo": "sin key"}
    assert res["estado"] == "partial" and res["clusters"] == []


def test_env_key_lee_dotenv(monkeypatch, tmp_path):
    monkeypatch.delenv("BING_KEY", raising=False)
    env = tmp_path / ".env"
    env.write_text("# comentario\nexport BING_KEY='abc'\nOTRA=1\n", encoding="utf-8")
    assert face.env_key("BING_KEY", env) == "abc"
    assert face.env_key("SERPAPI_KEY", env) == ""


def test_google_lens_con_key_skipped_por_falta_de_url(monkeypatch):
    monkeypatch.setenv("SERPAPI_KEY", "k")
    res = face.search(b"x", b"x", ["google_lens"])
    assert res["cobertura"]["google_lens"]["estado"] == "skipped"
    assert "URL" in res["cobertura"]["google_lens"]["motivo"]


def test_parse_bing_muestra_sintetica():
    # muestra escrita a mano con la forma documentada de la API, no un crudo real
    raw = json.dumps({"tags": [{"actions": [
        {"actionType": "VisualSearch", "data": {"value": [{"hostPageUrl": "https://no.es"}]}},
        {"actionType": "PagesIncluding", "data": {"value": [
            {"hostPageUrl": "https://a.es/p", "contentUrl": "https://a.es/i.jpg",
             "thumbnailUrl": "https://tse.mm.bing.net/th?id=1", "name": "A"},
            {"contentUrl": "https://sin-pagina.es/i.jpg"}]}}]}]})
    got = face.parse_bing(raw)
    assert [(x["source_page"], x["match_url"], x["title"], x["score"]) for x in got] == \
        [("https://a.es/p", "https://a.es/i.jpg", "A", None)]
    assert face.parse_bing("") == [] and face.parse_bing("[]") == []


def test_providers_all_sin_keys_partial_tabla_y_exit_0(sin_keys, monkeypatch, tmp_path, capsys):
    def caido(crop, full):
        raise face.Skipped("sin red en tests")
    provs = dict(face.PROVIDERS)
    for n in ("yandex", "tineye"):
        provs[n] = face._FnProvider(n, caido)
    monkeypatch.setattr(face, "PROVIDERS", provs)
    assert face.main([str(FIX), "--out", str(tmp_path), "--providers", "all"]) == 0
    rep = json.loads((tmp_path / "informe.json").read_text())
    assert rep["estado"] == "partial"
    assert set(rep["cobertura"]) == set(provs)
    assert all(c["estado"] == "skipped" for c in rep["cobertura"].values())
    err = capsys.readouterr().err
    assert "proveedor" in err and "job: partial" in err


@pytest.mark.parametrize("name,env", [("pimeyes", "PIMEYES_KEY"), ("facecheck", "FACECHECK_KEY"),
                                      ("lenso", "LENSO_KEY")])
def test_hueco_facial_con_key_sigue_skipped_sin_red(sin_keys, monkeypatch, name, env):
    monkeypatch.setenv(env, "k")
    res = face.search(b"x", b"x", [name])
    assert res["cobertura"][name] == {"estado": "skipped",
                                      "motivo": "reconocimiento facial: sin cliente implementado"}
    assert res["estado"] == "partial"


# ── yandex: subida intermitente ─────────────────────────────────────────
_UP = '{"cnt":"x","blocks":[{"name":{},"params":{"cbirId":"1/abc"}}]}'


def test_find_cbir_id_en_cualquier_ruta():
    assert face.find_cbir_id(_UP) == "1/abc"
    assert face.find_cbir_id('{"data":{"nested":[{"cbir_id":"9/z"}]}}') == "9/z"
    assert face.find_cbir_id("<html>cbirId: \"7/q\"</html>") == "7/q"
    assert face.find_cbir_id('{"blocks":[]}') is None
    assert face.find_cbir_id("") is None


def test_yandex_reintenta_la_subida(monkeypatch, tmp_path):
    monkeypatch.setattr(face, "RAW_DIR", tmp_path)
    monkeypatch.setattr(face.time, "sleep", lambda s: None)
    respuestas = iter([(200, '{"blocks":[]}'), (200, _UP),
                       (200, RAW_YANDEX.read_text(encoding="utf-8"))])
    monkeypatch.setattr(face, "fetch", lambda url, **kw: next(respuestas))
    assert face.yandex(b"c", b"f")  # segundo intento da cbirId y devuelve matches


def test_yandex_sin_cbir_id_vuelca_cuerpo_y_declara_codigo(monkeypatch, tmp_path):
    monkeypatch.setattr(face, "RAW_DIR", tmp_path)
    monkeypatch.setattr(face.time, "sleep", lambda s: None)
    monkeypatch.setattr(face, "fetch", lambda url, **kw: (200, '{"blocks":[],"x":"cuerpo-raro"}'))
    with pytest.raises(face.Skipped) as e:
        face.yandex(b"c", b"f")
    assert "sin cbirId" in str(e.value) and "http 200" in str(e.value)
    dumps = list(tmp_path.glob("yandex_subida_fallo_200_*.txt"))
    assert len(dumps) == 1 and "cuerpo-raro" in dumps[0].read_text()


def test_yandex_bloqueo_http_se_declara(monkeypatch):
    monkeypatch.setattr(face, "fetch", lambda url, **kw: (403, "Forbidden"))
    with pytest.raises(face.Skipped) as e:
        face.yandex(b"c", b"f")
    assert str(e.value) == "captcha o bloqueo (http 403)"   # sin reintento
