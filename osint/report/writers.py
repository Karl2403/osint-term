from __future__ import annotations

import csv
import json
import re
import time
from collections import Counter
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from ..core.explain import explain
from ..core.models import SEV_RANK, Sev


def safe_name(target: str) -> str:
    name = Path(target).name if ("/" in target or "\\" in target) else target
    name = re.sub(r"[^\w.@+-]+", "_", name).strip("_.")
    return (name or "objetivo")[:80]


class Reporter:
    """Escribe en vivo a JSONL y acumula para los informes finales."""

    def __init__(self, out_dir: Path, target: str, meta: dict | None = None) -> None:
        stamp = time.strftime("%Y%m%d-%H%M%S")
        self.dir = Path(out_dir) / f"{safe_name(target)}-{stamp}"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.jsonl = (self.dir / "results.jsonl").open("a", encoding="utf-8")
        self.rows: list[dict] = []
        self.target = target
        self.meta = meta or {}
        self.started = time.time()

    def emit(self, res) -> None:
        d = res.to_dict()
        d["explanation"] = explain(res)
        self.rows.append(d)
        if not self.jsonl.closed:
            self.jsonl.write(json.dumps(d, ensure_ascii=False, default=str) + "\n")
            self.jsonl.flush()

    # ── utilidades ───────────────────────────────────────────────────────
    def _real(self) -> list[dict]:
        return [r for r in self.rows if r["kind"] != "error"]

    def _errors(self) -> list[dict]:
        return [r for r in self.rows if r["kind"] == "error"]

    def _sorted(self, rows: list[dict] | None = None) -> list[dict]:
        rows = self._real() if rows is None else rows
        return sorted(rows, key=lambda r: (SEV_RANK[Sev(r["severity"])], -r["confidence"]))

    def summary(self) -> dict:
        sev = Counter(r["severity"] for r in self._real())
        ents = Counter(r["entity"]["type"] for r in self._real() if r["kind"] == "entity")
        mods = Counter(r["module"] for r in self._real())
        return {"severities": {s.value: sev.get(s.value, 0) for s in Sev},
                "entities": dict(ents), "modules": dict(mods),
                "total": len(self._real()), "errors": len(self._errors()),
                "duration_s": round(time.time() - self.started, 1)}

    # ── formatos ─────────────────────────────────────────────────────────
    def json(self) -> Path:
        p = self.dir / "report.json"
        p.write_text(json.dumps({"target": self.target, "meta": self.meta,
                                 "generated": time.strftime("%Y-%m-%d %H:%M:%S"),
                                 "summary": self.summary(), "results": self.rows},
                                indent=2, ensure_ascii=False, default=str), encoding="utf-8")
        return p

    def csv(self) -> Path:
        p = self.dir / "report.csv"
        fields = ["ts", "severity", "confidence", "kind", "module", "entity_type", "entity",
                  "title", "explanation", "source", "data"]
        with p.open("w", newline="", encoding="utf-8-sig") as fh:
            w = csv.DictWriter(fh, fieldnames=fields)
            w.writeheader()
            for r in self._sorted(self.rows):
                w.writerow({
                    "ts": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r["ts"])),
                    "severity": r["severity"], "confidence": r["confidence"], "kind": r["kind"],
                    "module": r["module"], "entity_type": r["entity"]["type"],
                    "entity": r["entity"]["value"], "title": r["title"],
                    "explanation": r.get("explanation", ""), "source": r.get("source") or "",
                    "data": json.dumps(r.get("data") or {}, ensure_ascii=False, default=str)[:2000],
                })
        return p

    def markdown(self) -> Path:
        s = self.summary()
        lines = [f"# Informe OSINT — `{self.target}`", "",
                 f"- Generado: {time.strftime('%Y-%m-%d %H:%M')}",
                 (f"- Perfil: {self.meta.get('profile', '-')} · profundidad "
                  f"{self.meta.get('depth', '-')} · modo "
                  f"{'pasivo' if self.meta.get('safe', True) else 'activo'}"),
                 (f"- Resultados: {s['total']} · errores de módulos: {s['errors']} · "
                  f"duración: {s['duration_s']} s"), "",
                 "| Crítico | Alto | Medio | Bajo | Info |", "|---|---|---|---|---|",
                 "| " + " | ".join(str(s["severities"][k]) for k in
                                  ("critical", "high", "medium", "low", "info")) + " |",
                 "", "## Hallazgos", ""]
        ordered = self._sorted()
        for sev in (Sev.CRIT, Sev.HIGH, Sev.MED, Sev.LOW, Sev.INFO):
            group = [r for r in ordered if r["severity"] == sev.value]
            if not group:
                continue
            lines += [f"### {sev.value.upper()} ({len(group)})", ""]
            for r in group:
                lines.append(f"- **{r['title']}** — `{r['entity']['value']}` "
                             f"({r['module']}, conf. {r['confidence']})")
                if sev is not Sev.INFO:
                    lines.append(f"  - {r.get('explanation', '')}")
                if r.get("source"):
                    lines.append(f"  - fuente: <{r['source']}>")
            lines.append("")
        if self._errors():
            lines += ["## Módulos con incidencias", ""]
            for r in self._errors():
                lines.append(f"- `{r['module']}` sobre `{r['entity']['value']}`: {r['title']}")
            lines.append("")
        p = self.dir / "report.md"
        p.write_text("\n".join(lines), encoding="utf-8")
        return p

    def html(self) -> Path:
        env = Environment(loader=FileSystemLoader(Path(__file__).parent / "templates"),
                          autoescape=select_autoescape(["html", "j2"]))

        def pretty(v) -> str:
            return json.dumps(v, indent=2, ensure_ascii=False, default=str)[:4000]

        env.filters["pretty"] = pretty
        fichas = [r for r in self.rows
                  if r["kind"] == "data" and isinstance(r.get("data"), dict) and "ficha" in r["data"]]
        labels = {"person": "Personas / nombres", "email": "Correos", "phone": "Teléfonos",
                  "username": "Usuarios / alias", "social": "Perfiles sociales", "url": "Webs",
                  "domain": "Dominios", "ip": "IPs", "company": "Empresas", "hash": "Hashes",
                  "crypto": "Carteras", "asn": "ASN", "cert": "Certificados", "cidr": "Rangos"}
        entities: dict[str, dict[str, dict]] = {}
        for r in self._real():
            if r["kind"] != "entity":
                continue
            t = r["entity"]["type"]
            entities.setdefault(labels.get(t, t), {}).setdefault(
                r["entity"]["value"], {"value": r["entity"]["value"], "module": r["module"],
                                       "title": r["title"], "source": r.get("source")})
        order = list(labels.values())
        entities_out: dict[str, list[dict]] = {
            k: list(entities[k].values())
            for k in sorted(entities, key=lambda k: order.index(k) if k in order else 99)}
        html = env.get_template("report.html.j2").render(
            fichas=fichas, entities=entities_out,
            target=self.target, rows=self._sorted(), errors=self._errors(),
            summary=self.summary(), meta=self.meta,
            generated=time.strftime("%Y-%m-%d %H:%M"))
        p = self.dir / "report.html"
        p.write_text(html, encoding="utf-8")
        return p

    def write_all(self, html: bool = True) -> list[Path]:
        out = [self.json(), self.csv(), self.markdown()]
        if html:
            out.append(self.html())
        return out

    def close(self) -> None:
        if not self.jsonl.closed:
            self.jsonl.close()


def purge_out(out_dir: Path | str, keep: int, protect: Path | None = None) -> list[Path]:
    """Borra los jobs más antiguos de ``out_dir`` dejando ``keep``. Devuelve los borrados.

    Solo toca directorios que son jobs (tienen ``results.jsonl`` o ``report.json``); ``protect``
    (el job en curso) nunca se borra y cuenta como uno de los ``keep``.
    """
    import shutil
    base = Path(out_dir)
    if keep < 1 or not base.is_dir():
        return []
    jobs = [d for d in base.iterdir()
            if d.is_dir() and ((d / "results.jsonl").exists() or (d / "report.json").exists())]
    jobs.sort(key=lambda d: (d.stat().st_mtime, d.name), reverse=True)
    if protect is not None and protect in jobs:
        jobs.remove(protect)
        jobs.insert(0, protect)
    borrados = jobs[keep:]
    for d in borrados:
        shutil.rmtree(d, ignore_errors=True)
    return borrados
