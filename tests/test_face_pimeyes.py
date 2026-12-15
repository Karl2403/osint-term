"""PimEyes: parseo puro, conducción simulada y reglas de consenso. Sin red ni navegador."""
from __future__ import annotations

import builtins
import json
from pathlib import Path

import pytest

pytest.importorskip("cv2")

from osint import face, face_pimeyes, face_pivot

FIXTURE = Path(__file__).resolve().parent.parent / "fixtures" / "raw_pimeyes.html"
captura = pytest.mark.skipif(
    not FIXTURE.is_file(),
    reason="falta fixtures/raw_pimeyes.html: pendiente la tarea «capturar el fixture de PimEyes» "
           "(osint --pimeyes-login y python -m osint.face_pimeyes --capture <imagen>; ver docs/face.md)")

CARD = ('<div class="result-card"><img src="{t}"><span class="score">{s}</span>'
        '<span class="angle">{a}</span>{link}</div>')


def pagina(n: int, *, origen: bool, paywall: bool = False) -> str:
    cards = "".join(CARD.format(
        t=f"https://thumbs.pimeyes.com/{i}.jpg", s=f"{90 - i} %", a="Frontal",
        link=f'<a href="https://sitio{i}.example/Ana_Perez">Ana Perez</a>' if origen else "")
        for i in range(n))
    extra = "<p>Unlock access to current search results for 17.99 EUR</p>" if paywall else ""
    return ('<html><body><header><img src="https://pimeyes.com/logo.png"></header>'
            f"<h2>BEST MATCH</h2>{cards}{extra}</body></html>")


@captura
def test_parse_pimeyes_extrae_caras():
    raw = FIXTURE.read_text(encoding="utf-8")
    ms = face.parse_pimeyes(raw)
    assert len(ms) > 0
    assert all(m["bloque"] == "cara" and m["provider"] == "pimeyes" for m in ms)
    assert all(m["thumbnail_url"].startswith("https://") for m in ms)


@captura
def test_parse_pimeyes_sin_sesion_marca_bloqueado():
    ms = face.parse_pimeyes(FIXTURE.read_text(encoding="utf-8"))
    assert ms and all(m["bloqueado"] is True for m in ms)
    assert all("pimeyes.com" in m["source_page"] for m in ms)


def test_parse_pimeyes_sintetico_con_origen():
    ms = face.parse_pimeyes(pagina(3, origen=True))
    assert len(ms) == 3 and all(m["bloqueado"] is False for m in ms)
    assert ms[0]["source_page"] == "https://sitio0.example/Ana_Perez"
    assert ms[0]["score"] == 90.0 and ms[0]["angulo"] == "Frontal"
    assert face.parse_pimeyes(pagina(3, origen=False))[0]["bloqueado"] is True


def test_parse_pimeyes_paywall_y_vacio():
    ms = face.parse_pimeyes(pagina(2, origen=True, paywall=True))
    assert len(ms) == 2 and all(m["bloqueado"] is True for m in ms)
    assert all(face_pimeyes._is_pimeyes(m["source_page"]) for m in ms)
    assert face.parse_pimeyes("") == []
    assert face.parse_pimeyes("<html>captcha</html>") == []


@pytest.fixture
def aislado(monkeypatch, tmp_path):
    monkeypatch.setattr(face, "RAW_DIR", tmp_path / "raw")
    monkeypatch.setattr(face_pimeyes, "SESSION_FILE", tmp_path / "sesion.json")
    return tmp_path


def test_pimeyes_sin_navegador_skipped(aislado, monkeypatch):
    (aislado / "sesion.json").write_text('[{"name": "a", "value": "b", "domain": "pimeyes.com", "path": "/"}]')
    real = builtins.__import__

    def sin_playwright(name, *a, **kw):
        if name.startswith("playwright"):
            raise ImportError(name)
        return real(name, *a, **kw)
    monkeypatch.setattr(builtins, "__import__", sin_playwright)
    with pytest.raises(face.Skipped, match="sin navegador"):
        face.pimeyes(b"x", b"x")


def _navegador_simulado(monkeypatch, paginas):
    """_drive falso: devuelve (html, url) según las cookies recibidas; anota cada llamada."""
    monkeypatch.setattr(face_pimeyes, "_import_playwright", lambda: object())
    llamadas: list[bool] = []

    def drive(crop, cookies, faces_url):
        llamadas.append(bool(cookies))
        return paginas(bool(cookies))
    monkeypatch.setattr(face_pimeyes, "_drive", drive)
    return llamadas


URL = "https://pimeyes.com/en/search/abc?faces=tok"


def test_pimeyes_sin_cookies_busca_y_bloquea_todo(aislado, monkeypatch):
    llamadas = _navegador_simulado(monkeypatch, lambda ck: (pagina(4, origen=True), URL))
    ms = face.pimeyes(b"r", b"")
    assert llamadas == [False]
    assert len(ms) == 4 and all(m["bloqueado"] is True and m["source_page"] == URL for m in ms)
    res = face.search(b"r2", b"", ["pimeyes"])
    assert res["estado"] == "partial"
    assert res["cobertura"]["pimeyes"] == {"estado": "used", "coincidencias": 4,
                                           "motivo": "sin sesión: orígenes bloqueados"}


def test_pimeyes_cookie_caducada_degrada_a_sin_sesion(aislado, monkeypatch):
    (aislado / "sesion.json").write_text('[{"name": "a", "value": "b"}]')
    muro = '<html><form><input type="password"></form>Please log in</html>'
    llamadas = _navegador_simulado(
        monkeypatch, lambda ck: (muro, BASEURL) if ck else (pagina(3, origen=True), URL))
    ms = face.pimeyes(b"r", b"")
    assert llamadas == [True, False]
    assert len(ms) == 3 and all(m["bloqueado"] for m in ms)
    _, meta = face_pimeyes.raw_paths(b"r")
    assert json.loads(meta.read_text())["sesion"] is False


def test_pimeyes_muro_de_login_sin_resultados_es_skipped(aislado, monkeypatch):
    _navegador_simulado(monkeypatch, lambda ck: ('<input type="password">', BASEURL))
    with pytest.raises(face.Skipped, match="login"):
        face.pimeyes(b"r", b"")


def test_search_atrapa_las_dos_clases_skipped(monkeypatch):
    import sys
    import types
    clone = type("Skipped", (Exception,), {})
    fake = types.ModuleType("__main__")
    fake.Skipped = clone
    monkeypatch.setitem(sys.modules, "__main__", fake)

    def boom(c, f):
        raise clone("motivo de la otra clase")
    monkeypatch.setitem(face.PROVIDERS, "x", face._FnProvider("x", boom))
    res = face.search(b"", b"", ["x"])
    assert res["cobertura"]["x"] == {"estado": "skipped", "motivo": "motivo de la otra clase"}


def test_pimeyes_usa_cache_por_sha1(aislado, monkeypatch):
    raw, _ = face_pimeyes.raw_paths(b"recorte")
    raw.parent.mkdir(parents=True)
    raw.write_text(pagina(2, origen=False), encoding="utf-8")

    def no(*a, **kw):
        raise AssertionError("con crudo en caché no se instancia el navegador")
    monkeypatch.setattr(face_pimeyes, "_import_playwright", no)
    monkeypatch.setattr(face_pimeyes, "_drive", no)
    assert len(face.pimeyes(b"recorte", b"")) == 2


def test_pimeyes_con_sesion_guarda_crudo_y_token(aislado, monkeypatch):
    (aislado / "sesion.json").write_text('[{"name": "a", "value": "b", "domain": "pimeyes.com", "path": "/"}]')
    url = "https://pimeyes.com/en/search/abc?faces=tok"
    monkeypatch.setattr(face_pimeyes, "_import_playwright", lambda: object())
    llamadas = []
    monkeypatch.setattr(face_pimeyes, "_drive",
                        lambda crop, ck, fu: llamadas.append(fu) or (pagina(2, origen=False), url))
    ms = face.pimeyes(b"r", b"")
    assert len(ms) == 2 and all(m["source_page"] == url for m in ms)
    _, meta = face_pimeyes.raw_paths(b"r")
    assert json.loads(meta.read_text())["faces"] == "tok"
    face.pimeyes(b"r", b"")                      # segunda vez: caché, sin navegar
    assert llamadas == [""]


def test_pimeyes_captcha_skipped(aislado, monkeypatch):
    (aislado / "sesion.json").write_text('[{"name": "a", "value": "b"}]')
    monkeypatch.setattr(face_pimeyes, "_import_playwright", lambda: object())
    monkeypatch.setattr(face_pimeyes, "_drive", lambda *a: ("<html>Just a moment... captcha</html>", BASEURL))
    res = face.search(b"r", b"", ["pimeyes"])
    assert res["estado"] == "partial"
    assert res["cobertura"]["pimeyes"]["motivo"] == "captcha o bloqueo (pimeyes)"


BASEURL = "https://pimeyes.com/en/search"


def test_cara_no_afirma_nombre_sola():
    raw = pagina(3, origen=True)
    for i in range(3):
        raw = raw.replace(f"sitio{i}.example", "unico.example")
    cfg = {"face": {"nombre_min_proveedores": 1}}
    ent = face_pivot.person_from_raws([(raw, "pimeyes:crudo")], cfg)
    assert ent is not None and ent.value == "Ana Perez"
    assert ent.meta["afirmada"] is False and ent.meta["candidata"] is True


def test_cara_bajo_cara_min_no_aporta_nombre():
    raw = pagina(1, origen=True).replace("90 %", "40 %")
    assert face_pivot.person_from_raws([(raw, "pimeyes:crudo")]) is None


def test_consenso_cara_sube_a_alta_y_ordena_tras_sitios():
    cara = {"provider": "pimeyes", "bloque": "cara", "source_page": "https://a.example/x",
            "score": 85.0, "thumbnail_url": "https://t/1.jpg"}
    sitio = {"provider": "yandex", "bloque": "sitios", "source_page": "https://b.example/y", "score": None}
    bloq = {"provider": "pimeyes", "bloque": "cara", "bloqueado": True,
            "source_page": BASEURL, "thumbnail_url": "https://t/2.jpg"}
    cl = face.consensus([cara, sitio, bloq])
    by = {c["dominio"]: c for c in cl}
    assert by["a.example"]["banda"] == "alta" and by["a.example"]["bloque"] == "cara"
    assert by["b.example"]["banda"] == "baja" and by["b.example"]["bloque"] == "sitios"
    assert by["pimeyes.com"]["banda"] == "baja"
    assert cl[0]["dominio"] == "b.example"


def test_match_sin_bloque_cae_en_similares():
    cl = face.consensus([{"provider": "x", "source_page": "https://z.example/1", "score": 0.9}])
    assert cl[0]["bloque"] == "similares" and cl[0]["paginas"][0]["bloque"] == "similares"


def test_cara_sin_score_no_es_alta():
    cl = face.consensus([{"provider": "pimeyes", "bloque": "cara", "source_page": "https://z.example/1",
                          "score": None}])
    assert cl[0]["banda"] == "media"
    bajo = face.consensus([{"provider": "pimeyes", "bloque": "cara", "source_page": "https://z.example/1",
                            "score": 50}])
    assert bajo[0]["banda"] == "baja"


def test_proveedores_de_duplicados_emiten_sitios():
    from osint.face import parse_tineye
    ms = parse_tineye('{"matches":[{"score":1,"image_url":"https://t/x.jpg","backlinks":'
                      '[{"backlink":"https://a.example/p","url":"https://a.example/i.jpg"}]}]}')
    assert ms[0]["bloque"] == "sitios"


def test_dhash_9x8_no_sufre_con_desenfoque():
    import cv2
    import numpy as np
    rng = np.random.default_rng(1)
    img = cv2.GaussianBlur(rng.integers(0, 255, (128, 128), dtype=np.uint8), (0, 0), 3)
    borroso = cv2.GaussianBlur(img, (0, 0), 6)
    enc = lambda a: cv2.imencode(".png", a)[1].tobytes()
    d = face.hamming(face.dhash(enc(img)), face.dhash(enc(borroso)))
    assert d <= 16 and face.dhash(b"no imagen") is None


def test_media_faces_es_experimental_hasta_tener_captura():
    from osint.core.registry import REGISTRY, load_modules
    load_modules()
    m = REGISTRY["media.faces"]
    if FIXTURE.is_file():
        assert not m.experimental, "hay captura real: verifica el parser y quita experimental"
    else:
        assert m.experimental and "PimEyes" in m.experimental_motivo


def test_resultados_pimeyes_avisan_de_que_no_estan_validados():
    from osint.modules.media.faces import NO_VALIDADO
    assert "no está validado" in NO_VALIDADO


def test_informe_avisa_de_resultados_experimentales():
    plantilla = (Path(__file__).resolve().parent.parent / "osint" / "report" / "templates" / "informe.html")
    assert "Experimental: el parser de PimEyes no está validado" in plantilla.read_text(encoding="utf-8")
