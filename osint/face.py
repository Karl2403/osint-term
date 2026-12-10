"""Detección y recorte de caras (etapa 1): local, sin red.

Uso: python -m osint.face <imagen> --out salida/
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

import cv2
import numpy as np

MIN_SIDE = 128          # lado mínimo (px) para considerar una cara utilizable
SHARP_REF = 100.0       # varianza del laplaciano a partir de la cual la nitidez satura
MARGIN = 0.25
CROP_SIZE = 512
JPEG_QUALITY = 95

_CASCADE = Path(cv2.data.haarcascades) / "haarcascade_frontalface_default.xml"  # type: ignore[attr-defined]


def _load(path: str | Path) -> np.ndarray:
    img = cv2.imread(str(path), cv2.IMREAD_COLOR)
    if img is None:
        raise ValueError(f"no se puede leer la imagen: {path}")
    return img


def _sharpness(gray: np.ndarray) -> float:
    return float(cv2.Laplacian(gray, cv2.CV_64F).var())


def detect_faces(path: str | Path) -> list[dict[str, Any]]:
    """Caras frontales: [{bbox: [x, y, w, h], lado, nitidez}]."""
    img = _load(path)
    gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
    cascade = cv2.CascadeClassifier(str(_CASCADE))
    rects = cascade.detectMultiScale(gray, scaleFactor=1.1, minNeighbors=6, minSize=(24, 24))
    faces = []
    for x, y, w, h in (rects if len(rects) else []):
        crop = gray[y:y + h, x:x + w]
        faces.append({
            "bbox": [int(x), int(y), int(w), int(h)],
            "lado": int(min(w, h)),
            "nitidez": round(_sharpness(crop), 2),
        })
    return faces


def quality_score(face: dict[str, Any]) -> float:
    """0-100: mitad tamaño (satura en MIN_SIDE), mitad nitidez. Bajo umbral, penalización fuerte."""
    lado = float(face["lado"])
    size = min(lado / MIN_SIDE, 1.0)
    sharp = min(float(face["nitidez"]) / SHARP_REF, 1.0)
    score = 50 * size + 50 * sharp
    if lado < MIN_SIDE:
        score *= 0.5
    return round(score, 1)


def usable(face: dict[str, Any]) -> bool:
    return face["lado"] >= MIN_SIDE and face["nitidez"] >= SHARP_REF * 0.2


def crop_face(path: str | Path, bbox: list[int], out_path: str | Path) -> Path:
    """Recorta con margen del 25 %, escala a 512x512 y guarda en JPEG 95."""
    img = _load(path)
    H, W = img.shape[:2]
    x, y, w, h = bbox
    mx, my = int(w * MARGIN), int(h * MARGIN)
    x0, y0 = max(x - mx, 0), max(y - my, 0)
    x1, y1 = min(x + w + mx, W), min(y + h + my, H)
    crop = cv2.resize(img[y0:y1, x0:x1], (CROP_SIZE, CROP_SIZE), interpolation=cv2.INTER_CUBIC)
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    if not cv2.imwrite(str(out), crop, [cv2.IMWRITE_JPEG_QUALITY, JPEG_QUALITY]):
        raise OSError(f"no se pudo escribir {out}")
    return out


def run(path: str | Path, out_dir: str | Path) -> dict[str, Any]:
    faces = detect_faces(path)
    for f in faces:
        f["calidad"] = quality_score(f)
        f["utilizable"] = usable(f)
    faces.sort(key=lambda f: f["calidad"], reverse=True)
    stem = Path(path).stem
    for i, f in enumerate(faces):
        f["sujeto"] = i == 0
        f["recorte"] = str(crop_face(path, f["bbox"], Path(out_dir) / f"{stem}_cara{i + 1}.jpg"))
    return {"imagen": str(path), "caras": faces}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="osint.face", description="Detección y recorte de caras")
    ap.add_argument("imagen")
    ap.add_argument("--out", default="salida/")
    args = ap.parse_args(argv)
    try:
        res = run(args.imagen, args.out)
    except (ValueError, OSError) as e:
        print(json.dumps({"error": str(e)}, ensure_ascii=False), file=sys.stderr)
        return 1
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
