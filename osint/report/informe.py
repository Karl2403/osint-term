"""Informe HTML autocontenido de un job (esquema osint-informe/1). Ver docs/informe.md.

Un único .html sin recursos externos: CSS, JS e imágenes inline, datos en un bloque
<script type="application/json" id="osint-data">. Determinista: mismo job, mismos bytes.
"""
from __future__ import annotations

import base64
import hashlib
import html
import io
import json
import math
import re
import time
import unicodedata
from collections import Counter
from pathlib import Path
from typing import Any

SCHEMA = "osint-informe/1"
GENERATOR = "osint-term informe 1.0"
ROOT = Path(__file__).resolve().parents[2]
DEMO_DIR = ROOT / "fixtures" / "jobs" / "DEMO"
TEMPLATE = Path(__file__).parent / "templates" / "informe.html"
MAX_SIDE = 1200
JPEG_Q = 80
MAX_IMAGES = 12
IMG_EXT = {".jpg", ".jpeg", ".png", ".webp", ".gif", ".bmp", ".tif", ".tiff"}

SECTIONS: list[tuple[str, str]] = [
    ("resumen", "Resumen"), ("identidad", "Identidad probable"), ("rostro", "Rostro"), ("parecidos", "Parecidos"),
    ("imagen", "Imagen y metadatos"), ("geo", "Geolocalización"),
    ("inversa", "Búsqueda inversa"), ("email", "Email"), ("telefono", "Teléfono"),
    ("usernames", "Usernames"), ("dominios", "Dominios e IP"), ("empresa", "Empresa"),
    ("grafo", "Grafo de relaciones"), ("cronologia", "Cronología"), ("evidencias", "Evidencias"),
    ("cobertura", "Cobertura"), ("metodologia", "Metodología y legal"), ("anexo", "Anexo técnico"),
]

# prefijo de módulo → sección (el primero que encaje)
_MODULE_SECTION = [
    ("media.reverse", "inversa"), ("media.faces.parecidos", "parecidos"), ("media.faces", "rostro"), ("face", "rostro"), ("media", "imagen"),
    ("person", "identidad"), ("email", "email"), ("phone", "telefono"),
    ("username", "usernames"), ("company", "empresa"),
    ("dns", "dominios"), ("web", "dominios"), ("ip", "dominios"), ("asn", "dominios"),
    ("url", "dominios"), ("intel", "dominios"), ("leak", "dominios"), ("hash", "dominios"),
    ("crypto", "dominios"),
]
SEV_WEIGHT = {"critical": 25.0, "high": 12.0, "medium": 5.0, "low": 2.0, "info": 0.5}
SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


# ── utilidades ──────────────────────────────────────────────────────────
def slug(v: str, n: int = 60) -> str:
    v = unicodedata.normalize("NFKD", str(v)).encode("ascii", "ignore").decode()
    v = re.sub(r"[^a-z0-9]+", "-", v.lower()).strip("-")
    return (v[:n].rstrip("-")) or "objetivo"


def section_of(module: str) -> str:
    for pre, sec in _MODULE_SECTION:
        if module == pre or module.startswith((pre + ".", pre + "_")):
            return sec
    return "evidencias"


def safe_json(obj: Any) -> str:
    """JSON apto para ir dentro de <script>: nada puede cerrar el bloque."""
    s = json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str)
    return (s.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
             .replace("\u2028", "\\u2028").replace("\u2029", "\\u2029"))


def _num(v: Any) -> float | None:
    try:
        f = float(v)
    except (TypeError, ValueError):
        return None
    return f if not math.isnan(f) and not math.isinf(f) else None


# ── carga del job ───────────────────────────────────────────────────────
def resolve_job(job: str, jobs_dir: Path | str = "out") -> Path:
    if job.upper() == "DEMO":
        return DEMO_DIR
    p = Path(job)
    if p.is_dir():
        return p
    q = Path(jobs_dir) / job
    if q.is_dir():
        return q
    raise FileNotFoundError(f"job no encontrado: {job} (buscado en {jobs_dir})")


def load_job(job_dir: Path) -> dict[str, Any]:
    rep = job_dir / "report.json"
    if rep.exists():
        d = json.loads(rep.read_text(encoding="utf-8"))
        d["_closed"] = True
        return d
    jl = job_dir / "results.jsonl"
    if not jl.exists():
        raise FileNotFoundError(f"{job_dir} no tiene report.json ni results.jsonl")
    rows = [json.loads(x) for x in jl.read_text(encoding="utf-8").splitlines() if x.strip()]
    last = max((r.get("ts", 0) for r in rows), default=0)
    return {"target": job_dir.name, "meta": {}, "results": rows, "_closed": False,
            "generated": time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(last))}


# ── imágenes ────────────────────────────────────────────────────────────
def image_data_uri(path: Path) -> dict[str, Any] | None:
    try:
        from PIL import Image, ImageOps
        with Image.open(path) as im0:
            img: Image.Image = ImageOps.exif_transpose(im0) or im0
            if img.mode not in ("RGB", "L"):
                bg = Image.new("RGB", img.size, (255, 255, 255))
                rgba = img.convert("RGBA")
                bg.paste(rgba, mask=rgba.split()[-1])
                img = bg
            img = img.convert("RGB")
            img.thumbnail((MAX_SIDE, MAX_SIDE), Image.Resampling.LANCZOS)
            buf = io.BytesIO()
            img.save(buf, "JPEG", quality=JPEG_Q, optimize=False, progressive=False)
            w, h = img.size
    except Exception:  # noqa: BLE001 — imagen ilegible: se omite, el informe sigue
        return None
    raw = buf.getvalue()
    return {"data_uri": "data:image/jpeg;base64," + base64.b64encode(raw).decode("ascii"),
            "w": w, "h": h, "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}


def collect_images(job_dir: Path, rows: list[dict], meta: dict) -> list[dict[str, Any]]:
    cands: list[Path] = []
    for r in rows:
        e = r.get("entity") or {}
        if e.get("type") == "image" and e.get("value"):
            cands.append(Path(e["value"]))
    for v in meta.get("images", []) or []:
        cands.append(Path(v))
    img_dir = job_dir / "images"
    if img_dir.is_dir():
        cands += sorted(p for p in img_dir.iterdir() if p.suffix.lower() in IMG_EXT)
    seen: set[str] = set()
    out: list[dict[str, Any]] = []
    for c in cands:
        p = c if c.is_absolute() else (job_dir / c if (job_dir / c).exists() else ROOT / c)
        if not p.is_file() or p.suffix.lower() not in IMG_EXT:
            continue
        key = str(p.resolve())
        if key in seen:
            continue
        seen.add(key)
        info = image_data_uri(p)
        if info:
            info.update(id=f"img{len(out) + 1}", label=p.name)
            out.append(info)
        if len(out) >= MAX_IMAGES:
            break
    return out


# ── geolocalización ─────────────────────────────────────────────────────
_LAT = ("lat", "latitude", "gps_lat", "GPSLatitude")
_LON = ("lon", "lng", "longitude", "gps_lon", "GPSLongitude")
_HEAD = ("heading", "bearing", "GPSImgDirection", "direction")


def _find_geo(d: Any, depth: int = 0) -> dict[str, float] | None:
    if not isinstance(d, dict) or depth > 3:
        return None
    lat = next((_num(d[k]) for k in _LAT if k in d and _num(d[k]) is not None), None)
    lon = next((_num(d[k]) for k in _LON if k in d and _num(d[k]) is not None), None)
    if lat is not None and lon is not None and -90 <= lat <= 90 and -180 <= lon <= 180:
        g: dict[str, Any] = {"lat": round(lat, 7), "lon": round(lon, 7)}
        h = next((_num(d[k]) for k in _HEAD if k in d and _num(d[k]) is not None), None)
        g["heading"] = None if h is None else round(h % 360, 2)
        return g
    for k in sorted(d):
        found = _find_geo(d[k], depth + 1)
        if found:
            return found
    return None


# ── normalización al esquema ────────────────────────────────────────────
def _entity(e: dict) -> dict[str, Any]:
    t, v = str(e.get("type", "")), str(e.get("value", ""))
    raw_meta = e.get("meta")
    m: dict[str, Any] = raw_meta if isinstance(raw_meta, dict) else {}
    return {"key": f"{t}:{v}", "type": t, "value": v, "depth": int(e.get("depth") or 0),
            "parent": e.get("parent"), "source": e.get("source") or "",
            "etiqueta": str(m.get("etiqueta") or "")}


_SKIP_RX = re.compile(r"^skipped(?:\s+([\w.\-]+))?\s*:\s*(.*)$", re.IGNORECASE | re.DOTALL)
_HTTP_RX = re.compile(r"^https?://\S+$", re.IGNORECASE)


SOURCE_KINDS = ("url", "local", "derived")
_LOCAL_RX = re.compile(r"^(?:local://[\w.\-]+|file:///\S+)$", re.IGNORECASE)

# ── resumen ejecutivo: entidades clave y acciones pendientes ───────────
_RESUMEN_TIPOS = [("person", "Personas"), ("email", "Correos"), ("phone", "Teléfonos"),
                  ("username", "Usuarios / alias"), ("social", "Perfiles sociales"),
                  ("domain", "Dominios"), ("ip", "IPs"), ("company", "Empresas"), ("crypto", "Carteras")]
_REQUIERE_RX = re.compile(r"requiere clave:\s*(.+)$", re.IGNORECASE)
_ENV_VAR_RX = re.compile(r"\b[A-Z][A-Z0-9]*(?:_[A-Z0-9]+){1,4}\b")


def entity_highlights(entities: list[dict], findings: list[dict], max_vals: int = 6) -> list[dict[str, Any]]:
    """Entidades clave por tipo, ordenadas por confianza máxima, para el resumen."""
    by_type: dict[str, list[dict]] = {}
    for e in entities:
        by_type.setdefault(e["type"], []).append(e)
    conf: dict[str, int] = {}
    for f in findings:
        if f["kind"] != "error":
            conf[f["entity"]] = max(conf.get(f["entity"], 0), f["confidence"])
    out: list[dict[str, Any]] = []
    for t, label in _RESUMEN_TIPOS:
        ents = by_type.get(t)
        if not ents:
            continue
        ents = sorted(ents, key=lambda e: (-conf.get(e["key"], 0), e["value"]))
        out.append({"tipo": t, "etiqueta": label, "total": len(ents),
                    "valores": [e["value"] for e in ents[:max_vals]]})
    return out


def _claves_de_motivo(motivo: str) -> list[str]:
    """Variables de entorno de API citadas en un motivo de omisión (nunca inventadas)."""
    from ..core.config import KEY_ENV
    claves: list[str] = []
    m = _REQUIERE_RX.search(motivo or "")
    if m:
        for name in (x.strip() for x in m.group(1).split(",")):
            env = KEY_ENV.get(name)
            if env and env not in claves:
                claves.append(env)
    for env in _ENV_VAR_RX.findall(motivo or ""):
        if env not in claves:
            claves.append(env)
    return claves


def pending_actions(coverage: list[dict]) -> list[dict[str, Any]]:
    """Claves de API que ampliarían la cobertura, derivadas literalmente de los motivos de Cobertura."""
    from ..core.config import KEY_ENV, KEY_INFO
    info_por_env = {env: KEY_INFO.get(name, "") for name, env in KEY_ENV.items()}
    seen: dict[str, dict[str, Any]] = {}
    for c in coverage:
        if c.get("status") != "omitido" or not c.get("motivo"):
            continue
        for env in _claves_de_motivo(c["motivo"]):
            a = seen.setdefault(env, {"clave_env": env, "info": info_por_env.get(env, ""), "modulos": []})
            mod = str(c["module"]).split(":")[0]
            if mod not in a["modulos"]:
                a["modulos"].append(mod)
    return sorted(seen.values(), key=lambda a: a["clave_env"])


def classify_source(r: dict) -> tuple[str, str] | None:
    """(source_kind, source_url) si el hallazgo tiene fuente válida y retrieved_at, o None.

    url: http(s) externo. local: local://<módulo> o file:// del archivo analizado.
    derived: ``finding:<id>`` del hallazgo origen (se valida aparte, ver build_data).
    retrieved_at (ts) es obligatorio en los tres.
    """
    if (_num(r.get("ts")) or 0) <= 0:
        return None
    src = str(r.get("source") or "").strip()
    kind = str(r.get("source_kind") or "")
    if kind and kind not in SOURCE_KINDS:
        return None
    if kind == "derived" or (not kind and src.startswith("finding:")):
        return ("derived", src) if re.fullmatch(r"finding:\S+", src) else None
    if _HTTP_RX.match(src) and kind in ("", "url"):
        return "url", src
    if _LOCAL_RX.match(src) and kind in ("", "local"):
        return "local", src
    return None


def has_source(r: dict) -> bool:
    return classify_source(r) is not None


def retrieved_at(ts: Any) -> str:
    t = _num(ts)
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t)) if t else ""


def _skip_info(r: dict) -> tuple[str, str] | None:
    """(sufijo de módulo o '', motivo) si la fila declara un módulo/proveedor omitido."""
    m = _SKIP_RX.match(str(r.get("title", "")).strip())
    if m:
        return (m.group(1) or ""), m.group(2).strip()
    if r.get("kind") == "skipped":
        return "", str(r.get("note") or r.get("title") or "")
    return None


def _provider(r: dict) -> str:
    raw = r.get("data")
    d: dict[str, Any] = raw if isinstance(raw, dict) else {}
    p = d.get("provider") or d.get("engine") or r.get("module", "")
    return str(p)


def build_data(job_dir: Path, job: dict[str, Any]) -> dict[str, Any]:
    rows = list(job.get("results") or [])
    meta = dict(job.get("meta") or {})
    rows.sort(key=lambda r: (float(r.get("ts") or 0), str(r.get("module", "")), str(r.get("id", ""))))

    findings: list[dict[str, Any]] = []
    entities: dict[str, dict[str, Any]] = {}
    edges: dict[tuple[str, str, str], dict[str, Any]] = {}
    cov: dict[str, dict[str, Any]] = {}

    def cov_row(mod: str) -> dict[str, Any]:
        return cov.setdefault(mod, {"module": mod, "results": 0, "errors": 0, "sin_fuente": 0,
                                    "section": section_of(mod), "motivos": [], "skip": None})

    base_ids = {str(r.get("id")) for r in rows
                if not _skip_info(r) and r.get("kind") != "error"
                and (c0 := classify_source(r)) and c0[0] != "derived"}
    for r in rows:
        mod = str(r.get("module", ""))
        sk = _skip_info(r)
        if sk:  # módulo/proveedor omitido: va a Cobertura con su motivo, nunca como hallazgo
            c = cov_row(f"{mod}:{sk[0]}" if sk[0] else mod)
            c["skip"] = sk[1] or "motivo no registrado por el módulo"
            continue
        if r.get("kind") == "error":
            c = cov_row(mod)
            c["errors"] += 1
            c["motivos"].append(str(r.get("title", "")) + (f" — {r['note']}" if r.get("note") else ""))
            continue
        cls = classify_source(r)
        if cls and cls[0] == "derived" and cls[1].removeprefix("finding:") not in base_ids:
            cls = None  # el origen no existe o no es un hallazgo válido
        if cls is None:  # sin source_kind/source_url y retrieved_at no entra al informe
            cov_row(mod)["sin_fuente"] += 1
            continue
        cov_row(mod)["results"] += 1
        ent = _entity(r.get("entity") or {})
        prev = entities.get(ent["key"])
        if prev is None or ent["depth"] < prev["depth"]:
            entities[ent["key"]] = ent
        if r.get("kind") == "entity" and ent["parent"] and ent["parent"] != ent["key"]:
            edges[(ent["parent"], ent["key"], "derived_from")] = {
                "source": ent["parent"], "target": ent["key"], "rel": "derived_from",
                "module": str(r.get("module", ""))}
        findings.append({
            "id": str(r.get("id", "")), "module": mod, "provider": _provider(r),
            "category": str(r.get("category", "")), "kind": str(r.get("kind", "data")),
            "title": str(r.get("title", "")), "entity": ent["key"],
            "severity": str(r.get("severity", "info")), "confidence": int(r.get("confidence") or 0),
            "source": r.get("source") or "", "source_url": cls[1], "source_kind": cls[0],
            "retrieved_at": retrieved_at(r.get("ts")), "note": r.get("note") or "",
            "explanation": r.get("explanation") or "", "data": r.get("data") or {},
            "ts": float(r.get("ts") or 0), "section": section_of(mod),
        })

    tgt0 = str(job.get("target", job_dir.name))
    if meta.get("type") and not any(e["value"] == tgt0 for e in entities.values()):
        seed_key = f"{meta['type']}:{tgt0}"  # el objetivo lo da el usuario: no es un hallazgo
        entities[seed_key] = {"key": seed_key, "type": str(meta["type"]), "value": tgt0, "depth": 0, "parent": None,
                        "source": "seed", "etiqueta": ""}

    gj = job_dir / "graph.json"
    if gj.exists():
        try:
            g = json.loads(gj.read_text(encoding="utf-8"))
            for e in g.get("edges", g.get("links", [])):
                s, t = str(e.get("source")), str(e.get("target"))
                if s.startswith("finding:") or t.startswith("finding:") or s not in entities or t not in entities:
                    continue
                rel = str(e.get("rel", ""))
                edges[(s, t, rel)] = {"source": s, "target": t, "rel": rel, "module": str(e.get("module", ""))}
        except (ValueError, AttributeError):
            pass
    edges = {k: v for k, v in edges.items() if k[0] in entities and k[1] in entities}

    target = str(job.get("target", job_dir.name))
    seed = next((e for e in sorted(entities.values(), key=lambda e: (e["depth"], e["key"]))
                 if e["value"] == target), None)
    seed = seed or next(iter(sorted(entities.values(), key=lambda e: (e["depth"], e["key"]))), None)
    ttype = str(meta.get("type") or (seed["type"] if seed else "objetivo"))

    real = [f for f in findings if f["kind"] != "error"]
    errs = [c for c in cov.values() if c["errors"]]
    score = round(min(100.0, sum(SEV_WEIGHT.get(f["severity"], 0) * f["confidence"] / 100
                                 for f in real)), 1)
    geo = None
    for f in findings:
        g = _find_geo(f["data"])
        if g:
            g.update(label=f["title"], source=f["module"])
            geo = g
            break

    skipped_meta = meta.get("skipped") or []
    if isinstance(skipped_meta, dict):
        skipped_meta = dict(skipped_meta)
    else:
        skipped_meta = {str(m): "" for m in skipped_meta}
    for m, why in skipped_meta.items():
        c = cov_row(str(m))
        c["skip"] = c["skip"] or str(why) or "motivo no registrado por el módulo"
    for c in cov.values():
        if c["skip"] and not c["results"]:
            c["status"], c["motivo"] = "omitido", c["skip"]
        elif c["errors"] and not c["results"]:
            c["status"], c["motivo"] = "fallido", "; ".join(dict.fromkeys(c["motivos"]))[:400]
        else:
            c["status"] = "ejecutado"
            extra = []
            if c["errors"]:
                extra.append(f"{c['errors']} error(es): " + "; ".join(dict.fromkeys(c["motivos"]))[:300])
            if c["skip"]:
                extra.append("parcial: " + c["skip"])
            if c["sin_fuente"]:
                extra.append(f"{c['sin_fuente']} resultado(s) descartado(s) por no tener source_url")
            c["motivo"] = "; ".join(extra)
        if c["status"] != "ejecutado" and c["sin_fuente"]:
            c["motivo"] += f"; {c['sin_fuente']} resultado(s) descartado(s) por no tener source_url"
        c.pop("motivos"), c.pop("skip")

    images = collect_images(job_dir, rows, meta)
    generated = str(job.get("generated") or "")
    closed = bool(job.get("_closed"))
    status = ("abierto" if not closed else "cerrado con errores" if errs else "cerrado")

    counts = Counter(f["section"] for f in real)
    sev = Counter(f["severity"] for f in real)
    ent_by_type = Counter(e["type"] for e in entities.values())
    sec_counts = {
        "resumen": len(real), "identidad": counts["identidad"] + ent_by_type["person"],
        "rostro": counts["rostro"], "parecidos": counts["parecidos"], "imagen": counts["imagen"] + len(images),
        "geo": 1 if geo else 0, "inversa": counts["inversa"], "email": counts["email"],
        "telefono": counts["telefono"],
        "usernames": counts["usernames"] + ent_by_type["username"] + ent_by_type["social"],
        "dominios": counts["dominios"], "empresa": counts["empresa"] + ent_by_type["company"],
        "grafo": len(edges), "cronologia": len(findings), "evidencias": len(real),
        "cobertura": len(cov), "metodologia": 0, "anexo": 0,
    }
    data: dict[str, Any] = {
        "schema": SCHEMA, "generator": GENERATOR,
        "job": {"id": job_dir.name, "target": target, "type": ttype, "status": status,
                "closed": closed, "generated": generated, "meta": meta,
                "summary": job.get("summary") or {}, "score": score,
                "severities": {k: sev.get(k, 0) for k in SEV_RANK},
                "thumbnail": images[0]["id"] if images else None,
                "seed": seed["key"] if seed else None,
                "errors": sum(c["errors"] for c in cov.values()), "total": len(real),
                "sin_fuente": sum(c["sin_fuente"] for c in cov.values())},
        "sections": [{"id": i, "title": t, "count": sec_counts[i]} for i, t in SECTIONS],
        "entities": sorted(entities.values(), key=lambda e: (e["depth"], e["type"], e["value"])),
        "findings": findings,
        "edges": sorted(edges.values(), key=lambda e: (e["source"], e["target"], e["rel"])),
        "images": images, "geo": geo,
        "coverage": sorted(cov.values(), key=lambda c: c["module"]),
    }
    data["entidades_resumen"] = entity_highlights(data["entities"], data["findings"])
    data["job"]["acciones"] = pending_actions(data["coverage"])
    body = safe_json({k: v for k, v in data.items() if k != "integrity"})
    data["integrity"] = {"sha256": hashlib.sha256(body.encode("utf-8")).hexdigest(),
                         "algo": "sha256 del JSON canónico sin este campo"}
    return data


def file_name(data: dict[str, Any]) -> str:
    j = data["job"]
    m = re.match(r"(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2})", j.get("generated") or "")
    stamp = "".join(m.groups()[:3]) + "-" + "".join(m.groups()[3:]) if m else "00000000-0000"
    return f"{slug(j['type'], 20)}-{slug(j['target'])}-{stamp}.html"


def render(data: dict[str, Any]) -> str:
    tpl = TEMPLATE.read_text(encoding="utf-8")
    head, rest = tpl.split("__TITLE__", 1)
    mid, tail = rest.split("__DATA__", 1)
    title = html.escape(f"Informe OSINT · {data['job']['target']}", quote=True)
    return head + title + mid + safe_json(data) + tail


def build(job: str, jobs_dir: Path | str = "out", dest: Path | str | None = None) -> Path:
    job_dir = resolve_job(job, jobs_dir)
    data = build_data(job_dir, load_job(job_dir))
    if dest is None:
        dest = Path(jobs_dir) / "DEMO" if job_dir == DEMO_DIR else job_dir
    dest = Path(dest)
    dest.mkdir(parents=True, exist_ok=True)
    out = dest / file_name(data)
    out.write_text(render(data), encoding="utf-8", newline="\n")
    return out
