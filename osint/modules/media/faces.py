from __future__ import annotations

import asyncio
import tempfile
from pathlib import Path
from types import SimpleNamespace

from ...core.models import E, Entity, Result, Sev, result
from ...core.registry import module

M = "media.faces"
NO_VALIDADO = ("EXPERIMENTAL: el parser de PimEyes no está validado contra el sitio real; "
               "trata el recuento y las miniaturas como indicios sin contrastar.")


def _pipeline(path: str, depth: int, budget: int, cfg: dict | None = None) -> dict:
    """Detección, búsqueda inversa por rostro y pivotes. Bloqueante: corre en un hilo.

    Los pivotes por nombre solo se ejecutan si el nombre candidato pasa el filtro de figura
    pública de ``face_pivot.is_known_person``; para particulares queda ``skipped``.
    """
    from ... import face, face_pivot
    out_dir = Path(tempfile.mkdtemp(prefix="osint-caras-"))
    res = face.run(path, out_dir)
    full = Path(path).read_bytes()
    subj = next((f for f in res["caras"] if f["sujeto"]), None)
    crop = Path(subj["recorte"]).read_bytes() if subj else b""
    if crop:
        res.update(face.search(crop, full, list(face.PROVIDERS), cfg))
    else:
        res.update({"estado": "ok", "cobertura": {}, "clusters": []})

    a = SimpleNamespace(depth=depth, budget=budget, offline=False, cfg=cfg)
    res.update(face_pivot.stage(res, a))
    return res


@module("faces", "media", (E.IMAGE,),
        "Detecta personas, busca cada rostro en proveedores y pivota con el nombre (solo figuras públicas)",
        max_depth=0, experimental=True,
        experimental_motivo="parser de PimEyes sin verificar contra el sitio real")
async def run(ent: Entity, http, cfg) -> list[Result]:
    try:
        res = await asyncio.to_thread(_pipeline, ent.value, int(cfg.get("face_depth", 2)),
                                      int(cfg.get("face_budget", 20)), cfg)
    except ImportError as exc:
        return [result(M, "media", ent, f"skipped: falta dependencia ({exc}); pip install -e .[face]",
                       kind="error")]
    except Exception as exc:  # noqa: BLE001
        return [result(M, "media", ent, f"skipped: {type(exc).__name__}: {exc}"[:200], kind="error")]

    from ... import face
    caras = res["caras"]
    out = [result(M, "media", ent, f"{len(caras)} cara(s) detectada(s)"
                  + (f" · sujeto principal: calidad {caras[0]['calidad']}" if caras else ""),
                  kind="finding", severity=Sev.MED if caras else Sev.INFO,
                  data={"caras": [{k: c[k] for k in ("bbox", "lado", "calidad", "utilizable", "sujeto")}
                                  for c in caras]}, confidence=80)]
    for name, c in res.get("cobertura", {}).items():
        if c["estado"] == "skipped":
            out.append(result(M, "media", ent, f"skipped {name}: {c['motivo']}", severity=Sev.INFO,
                              confidence=100))
    caras = [(cl, pg) for cl in res.get("clusters", []) for pg in cl["paginas"] if pg.get("bloque") == "cara"]
    if caras:
        n = sum(pg.get("n_matches", 1) for _, pg in caras)
        miniaturas = sorted({t for _, pg in caras for t in pg.get("miniaturas", [])})
        bloq = [pg for _, pg in caras if pg.get("bloqueado")]
        data: dict = {"experimental": True, "coincidencias": n, "miniaturas": miniaturas[:60],
                      "origenes_legibles": sum(pg.get("n_matches", 1) for _, pg in caras if not pg.get("bloqueado"))}
        note = NO_VALIDADO
        if bloq:
            data["enlace_resultados"] = bloq[0]["source_page"]
            note = ("Orígenes tras pago: PimEyes muestra la coincidencia pero no dominio ni URL sin "
                    "desbloqueo. " + NO_VALIDADO)
        out.append(result(M + ".parecidos", "media", ent, f"Misma cara (PimEyes): {n} coincidencia(s)",
                          kind="finding", severity=Sev.LOW, confidence=40,
                          source=bloq[0]["source_page"] if bloq else None, data=data, note=note))
        for cl, pg in caras:
            if pg.get("bloqueado"):
                continue
            out.append(result(M + ".parecidos", "media", ent, f"Misma cara en {cl['dominio']}"
                              + (f": {pg['titulos'][0][:80]}" if pg["titulos"] else ""),
                              kind="finding", severity=Sev.LOW,
                              source=pg["source_page"], confidence=45, note=NO_VALIDADO,
                              data={"experimental": True, "score": pg.get("score_origen"), "angulo": ", ".join(pg.get("angulos", []))}))
    for cl in res.get("clusters", [])[:25]:
        for pg in [p for p in cl["paginas"] if p.get("bloque") != "cara"][:3]:
            out.append(result(M, "media", ent,
                              f"Rostro/imagen aparece en {cl['dominio']} ({', '.join(cl['proveedores'])})"
                              + (f": {pg['titulos'][0][:80]}" if pg["titulos"] else ""),
                              kind="finding", severity=Sev.MED if cl["banda"] == "alta" else Sev.LOW,
                              source=pg["source_page"], confidence=70 if cl["banda"] == "alta" else 40,
                              data={"score": pg["score"], "banda": pg["banda_score"]}))
    persona = res.get("persona")
    if persona:
        nombre = persona["value"]
        src_nombre = next((a["a"] for a in (persona.get("meta") or {}).get("aristas", [])
                           if str(a.get("a", "")).startswith("http")), None)
        pm = persona.get("meta") or {}
        tope = int(face.thresholds(cfg)["confianza_candidato_max"])
        if pm.get("afirmada"):
            out.append(result(M, "media", ent, f"Identidad probable: {nombre}", kind="finding",
                              severity=Sev.MED, confidence=70, source=src_nombre,
                              data={"proveedores": pm.get("proveedores", [])},
                              note="Nombre coincidente en 2 o más proveedores independientes."))
        else:
            out.append(result(M, "media", ent, f"Nombre candidato: {nombre}", kind="finding",
                              severity=Sev.LOW, confidence=min(45, tope), source=src_nombre,
                              data={"proveedores": pm.get("proveedores", [])},
                              note="Un solo proveedor lo apoya: candidato sin confirmar, no es una identificación."))
        for h in res.get("pivotes", {}).get("hallazgos", [])[:40]:
            if h.get("kind") == "finding":
                out.append(result(M, "media", ent, h["title"], kind="finding", severity=Sev.INFO,
                                  source=h.get("source"), confidence=h.get("confidence", 40),
                                  data={"via": h.get("module")}))
    else:
        motivo = res.get("pivotes", {}).get("cobertura", {})
        why = next((v["motivo"] for v in motivo.values() if v["estado"] == "skipped"), "sin nombre candidato")
        out.append(result(M, "media", ent, f"skipped pivotes: {why}", severity=Sev.INFO, confidence=100))
    return out
