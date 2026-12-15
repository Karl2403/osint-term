from __future__ import annotations

import asyncio
import contextlib
import re
import zipfile
from pathlib import Path
from typing import Any

from ...core.models import E, Entity, Result, Sev, result
from ...core.registry import module
from ...core.util import file_hashes

M = "media.docmeta"
PEOPLE = ("creator", "lastModifiedBy", "Author", "author", "Company", "Manager", "initial:creator",
          "dc:creator", "meta:initial-creator")


def _office(path: Path) -> dict:
    data: dict = {}
    with zipfile.ZipFile(path) as z:
        names = z.namelist()
        for name in ("docProps/core.xml", "docProps/app.xml", "meta.xml"):
            if name in names:
                xml = z.read(name).decode("utf-8", "ignore")
                for tag, val in re.findall(r"<(?:\w+:)?([\w-]+)[^>]*>([^<]{1,300})</", xml):
                    data[tag] = val.strip()
        media = [n for n in names if n.startswith(("word/media/", "xl/media/", "ppt/media/", "Pictures/"))]
        if media:
            data["imagenes_incrustadas"] = len(media)
        if "word/comments.xml" in names:
            authors = set(re.findall(r'w:author="([^"]+)"', z.read("word/comments.xml").decode("utf-8", "ignore")))
            data["autores_comentarios"] = sorted(authors)
        if "word/document.xml" in names:
            doc = z.read("word/document.xml").decode("utf-8", "ignore")
            revs = set(re.findall(r'<w:(?:ins|del) [^>]*w:author="([^"]+)"', doc))
            if revs:
                data["autores_revisiones"] = sorted(revs)
    return data


def _pdf(path: Path) -> dict:
    from pypdf import PdfReader
    r = PdfReader(str(path))
    data: dict[str, Any] = {k.lstrip("/"): str(v)[:300] for k, v in (r.metadata or {}).items()}
    data["paginas"] = len(r.pages)
    data["cifrado"] = r.is_encrypted
    with contextlib.suppress(Exception):
        xmp = r.xmp_metadata
        if xmp is not None:
            for attr in ("dc_creator", "pdf_producer", "xmp_creator_tool"):
                val = getattr(xmp, attr, None)
                if val:
                    data[f"xmp:{attr}"] = str(val)[:300]
    text = ""
    with contextlib.suppress(Exception):
        for p in r.pages[:5]:
            text += (p.extract_text() or "") + "\n"
    data["_texto"] = text[:20000]
    return data


@module("docmeta", "media", (E.DOC,), "Metadatos de PDF y Office/ODF: autor, software, fechas, revisiones")
async def run(ent: Entity, http, cfg) -> list[Result]:
    path = Path(ent.value).expanduser()
    if not path.is_file():
        return [result(M, "media", ent, "archivo no encontrado", kind="error")]
    suffix = path.suffix.lower()
    try:
        if suffix == ".pdf":
            data = await asyncio.to_thread(_pdf, path)
        elif suffix in (".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".docm", ".xlsm"):
            data = await asyncio.to_thread(_office, path)
        else:
            return [result(M, "media", ent, f"formato no soportado: {suffix}", kind="error")]
    except Exception as exc:  # noqa: BLE001
        return [result(M, "media", ent, f"No se pudo leer el documento: {type(exc).__name__}: {exc}",
                       kind="error")]
    text = data.pop("_texto", "")
    hashes = await asyncio.to_thread(file_hashes, path)
    out = [result(M, "media", ent, f"Metadatos del documento ({len(data)} campos)", kind="finding",
                  severity=Sev.MED if data else Sev.INFO, data={**data, "hashes": hashes}, confidence=95)]
    for k, v in data.items():
        if k in PEOPLE or k.endswith(("creator", "Author")) or k.startswith("autores_"):
            if v:
                out.append(result(M, "media", ent, f"Persona en metadatos ({k}): {str(v)[:80]}",
                                  kind="finding", severity=Sev.MED, confidence=90,
                                  note="Nombre de usuario o autor real: útil para deducir el "
                                       "formato de usuarios y correos de la organización."))
        elif k in ("Producer", "Creator", "Application", "AppVersion", "generator", "xmp:pdf_producer",
                   "xmp:xmp_creator_tool"):
            out.append(result(M, "media", ent, f"Software: {str(v)[:80]}", kind="finding",
                              severity=Sev.LOW, confidence=90))
    for em in sorted(set(re.findall(r"[\w.+-]+@[\w-]+\.[\w.-]+", text)))[:10]:
        e = Entity.maybe(E.EMAIL, em)
        if e:
            out.append(result(M, "media", ent, f"Correo en el texto: {e.value}", kind="entity",
                              entity=e, confidence=85))
    out.append(result(M, "media", ent, f"SHA-256 {hashes['sha256'][:16]}…", kind="entity",
                      entity=Entity(E.HASH, hashes["sha256"]), confidence=99))
    return out
