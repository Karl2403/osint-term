"""Etapa 1 de osint.face: detección, calidad y recorte, sin red."""
from __future__ import annotations

from pathlib import Path

import pytest

cv2 = pytest.importorskip("cv2")

from osint import face

FIX = Path(__file__).resolve().parent.parent / "fixtures" / "dos_personas.jpg"


def _write(img, tmp_path: Path, name: str) -> Path:
    p = tmp_path / name
    cv2.imwrite(str(p), img)
    return p


def _subject():
    x, y, w, h = face.detect_faces(FIX)[0]["bbox"]
    return x, y, w, h


def test_dos_personas(tmp_path):
    res = face.run(FIX, tmp_path)
    assert len(res["caras"]) == 2
    assert [f["sujeto"] for f in res["caras"]] == [True, False]
    assert res["caras"][0]["calidad"] >= res["caras"][1]["calidad"]
    for f in res["caras"]:
        out = cv2.imread(f["recorte"])
        assert out.shape[:2] == (512, 512)


def test_cara_borrosa_se_degrada(tmp_path):
    img = cv2.imread(str(FIX))
    nitida = face.detect_faces(FIX)
    borrosa = face.detect_faces(_write(cv2.GaussianBlur(img, (0, 0), 6), tmp_path, "b.jpg"))
    assert borrosa, "el desenfoque debe seguir detectándose para medir la degradación"
    for f in borrosa:
        assert f["nitidez"] < min(n["nitidez"] for n in nitida)
        assert not face.usable(f)


def test_cara_diminuta_se_rechaza(tmp_path):
    img = cv2.imread(str(FIX))
    small = cv2.resize(img, None, fx=0.25, fy=0.25, interpolation=cv2.INTER_AREA)
    pequenas = face.detect_faces(_write(small, tmp_path, "s.jpg"))
    assert pequenas
    for f in pequenas:
        assert f["lado"] < face.MIN_SIDE
        assert not face.usable(f)
        assert face.quality_score(f) < 50


def test_cara_de_perfil_no_se_toma_como_frontal(tmp_path):
    # Aproximación: media cara (solo un lado) no debe detectarse como frontal.
    img = cv2.imread(str(FIX))
    x, y, w, h = _subject()
    half = img[max(y - h // 2, 0):y + h + h // 2, x + w // 2 - 10:x + w + w // 2]
    assert face.detect_faces(_write(half, tmp_path, "p.jpg")) == []


def test_quality_score_umbral():
    assert face.quality_score({"lado": 200, "nitidez": 500}) == 100
    assert face.quality_score({"lado": 64, "nitidez": 500}) < 50
    assert face.quality_score({"lado": 200, "nitidez": 5}) < 60


def test_imagen_ilegible(tmp_path):
    bad = tmp_path / "x.jpg"
    bad.write_bytes(b"no es una imagen")
    assert face.main([str(bad), "--out", str(tmp_path)]) == 1
