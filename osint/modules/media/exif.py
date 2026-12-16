from __future__ import annotations

import asyncio
import json
import re
import shutil
import subprocess
from pathlib import Path

from ...core.models import E, Entity, Result, Sev, result
from ...core.registry import module
from ...core.util import file_hashes

M = "media.exif"
GPS_IFD, EXIF_IFD = 0x8825, 0x8769
NOMINATIM = "https://nominatim.openstreetmap.org/reverse"

# Secciones de la ficha: nombre de etiqueta (sin grupo) → etiqueta legible.
SECTIONS: dict[str, dict[str, str]] = {
    "autor": {
        "Artist": "Artista", "Author": "Autor", "Creator": "Creador", "XPAuthor": "Autor (Windows)",
        "By-line": "Autor (IPTC)", "By-lineTitle": "Cargo del autor", "AuthorsPosition": "Cargo",
        "OwnerName": "Propietario", "CameraOwnerName": "Propietario de la cámara",
        "Copyright": "Copyright", "CopyrightNotice": "Aviso de copyright", "Rights": "Derechos",
        "Credit": "Crédito", "Source": "Fuente", "Contact": "Contacto",
        "CreatorWorkEmail": "Correo del autor", "CiEmailWork": "Correo del autor",
        "CreatorWorkTelephone": "Teléfono del autor", "CiTelWork": "Teléfono del autor",
        "CreatorWorkURL": "Web del autor", "CiUrlWork": "Web del autor",
        "CreatorAddress": "Dirección del autor", "CiAdrExtadr": "Dirección del autor",
        "CreatorCity": "Ciudad del autor", "CiAdrCity": "Ciudad del autor",
        "CreatorRegion": "Región del autor", "CiAdrRegion": "Región del autor",
        "CreatorPostalCode": "C.P. del autor", "CiAdrPcode": "C.P. del autor",
        "CreatorCountry": "País del autor", "CiAdrCtry": "País del autor",
        "Writer-Editor": "Redactor", "CaptionWriter": "Redactor del pie",
    },
    "dispositivo": {
        "Make": "Marca", "Model": "Modelo", "UniqueCameraModel": "Modelo único",
        "DeviceManufacturer": "Fabricante (perfil)", "DeviceModel": "Modelo (perfil)",
        "LensMake": "Marca del objetivo", "LensModel": "Objetivo", "LensInfo": "Datos del objetivo",
        "BodySerialNumber": "Nº de serie (cuerpo)", "SerialNumber": "Nº de serie",
        "InternalSerialNumber": "Nº de serie interno", "CameraSerialNumber": "Nº de serie cámara",
        "LensSerialNumber": "Nº de serie objetivo", "ImageUniqueID": "ID único de imagen",
        "HostComputer": "Equipo / SO", "ContentIdentifier": "ID de contenido (Live Photo)",
        "FocalLength": "Distancia focal", "FocalLengthIn35mmFormat": "Focal equiv. 35 mm",
        "FNumber": "Apertura", "ExposureTime": "Exposición", "ISO": "ISO", "Flash": "Flash",
        "Orientation": "Orientación",
    },
    "software": {
        "Software": "Software", "CreatorTool": "Herramienta de creación",
        "ProcessingSoftware": "Software de procesado", "HistorySoftwareAgent": "Historial de edición",
        "HistoryAction": "Acciones de edición", "DocumentID": "ID de documento",
        "OriginalDocumentID": "ID de documento original", "InstanceID": "ID de instancia",
    },
    "fechas": {
        "DateTimeOriginal": "Fecha de captura", "CreateDate": "Fecha de creación",
        "DateTimeDigitized": "Fecha de digitalización", "ModifyDate": "Fecha de modificación",
        "DateTime": "Fecha (IFD0)", "DateCreated": "Fecha creada (IPTC/XMP)",
        "MetadataDate": "Fecha de metadatos", "OffsetTimeOriginal": "Zona horaria (captura)",
        "OffsetTime": "Zona horaria", "GPSDateStamp": "Fecha GPS (UTC)",
        "GPSTimeStamp": "Hora GPS (UTC)", "GPSDateTime": "Fecha-hora GPS (UTC)",
        "SubSecDateTimeOriginal": "Captura (con subsegundos)",
    },
    "ubicacion": {
        "GPSAltitude": "Altitud (m)", "GPSImgDirection": "Dirección de la cámara (°)",
        "GPSSpeed": "Velocidad", "GPSHPositioningError": "Error de posición (m)",
        "GPSProcessingMethod": "Método GPS", "GPSAreaInformation": "Área GPS",
        "City": "Ciudad (declarada)", "Sub-location": "Lugar (declarado)",
        "Location": "Lugar (declarado)", "Province-State": "Provincia (declarada)",
        "State": "Provincia (declarada)", "Country": "País (declarado)",
        "Country-PrimaryLocationName": "País (declarado)", "CountryCode": "Código de país",
    },
    "descripcion": {
        "ImageDescription": "Descripción", "Description": "Descripción", "Title": "Título",
        "Headline": "Titular", "Caption-Abstract": "Pie de foto", "UserComment": "Comentario",
        "XPComment": "Comentario (Windows)", "XPSubject": "Asunto (Windows)",
        "XPKeywords": "Palabras clave (Windows)", "Keywords": "Palabras clave",
        "Subject": "Etiquetas", "Rating": "Valoración", "Label": "Etiqueta",
    },
}
TITLES = {"autor": "Autor y contacto", "dispositivo": "Dispositivo", "software": "Software y edición",
          "fechas": "Fechas", "ubicacion": "Ubicación", "descripcion": "Descripción y etiquetas"}
NAME_FIELDS = {"Artist", "Author", "Creator", "XPAuthor", "By-line", "OwnerName", "CameraOwnerName",
               "Copyright", "CopyrightNotice", "Rights", "Credit", "Writer-Editor", "CaptionWriter"}
SENSITIVE = NAME_FIELDS | {"BodySerialNumber", "SerialNumber", "InternalSerialNumber",
                           "CameraSerialNumber", "LensSerialNumber", "HostComputer",
                           "CreatorWorkEmail", "CiEmailWork", "CreatorWorkTelephone", "CiTelWork",
                           "CreatorAddress", "CiAdrExtadr"}
EMAIL_RX = re.compile(r"[\w.+-]{1,64}@[\w-]+(?:\.[\w-]+)*\.[a-z]{2,24}", re.IGNORECASE)
URL_RX = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
PHONE_RX = re.compile(r"\+?\d[\d\s().-]{7,}\d")
NOISE = re.compile(r"(?i)\b(copyright|all rights reserved|todos los derechos reservados|"
                    r"derechos reservados|photo(?:graph)? by|foto(?:grafía)? de|by)\b|[©®℗]|"
                    r"\(c\)|\b(19|20)\d{2}\b")
NOT_NAMES = {"unknown", "desconocido", "camera owner", "owner", "picasa", "user", "usuario",
             "admin", "administrator", "default", "none", "n/a"}


# Marcas, modelos y software que aparecen en campos de autor/creador y no son personas. Un nombre se
# descarta si TODAS sus palabras están aquí (así "Sony Martinez" sigue siendo una persona).
EQUIPO_Y_SOFTWARE = {
    "canon", "nikon", "sony", "apple", "samsung", "huawei", "xiaomi", "google", "pixel", "iphone", "ipad",
    "galaxy", "gopro", "hero", "dji", "mavic", "fujifilm", "fuji", "olympus", "panasonic", "lumix", "leica",
    "pentax", "ricoh", "sigma", "tamron", "hasselblad", "kodak", "casio", "oppo", "oneplus", "motorola",
    "lg", "htc", "nokia", "xperia", "eos", "rebel", "powershot", "coolpix", "alpha", "cybershot", "camera",
    "digital", "corporation", "corp", "inc", "ltd", "co", "adobe", "photoshop", "lightroom", "illustrator",
    "bridge", "elements", "gimp", "snapseed", "picasa", "microsoft", "windows", "android", "ios", "macos",
    "capture", "one", "affinity", "photo", "darktable", "paint", "net", "canva", "instagram", "whatsapp",
    "facebook", "photos", "pro", "max", "plus", "ultra", "mini", "classic", "scanner", "scan", "image",
    "imagen", "foto", "software", "editor", "viewer", "raw", "dxo", "luminar", "pixelmator", "acdsee",
}
EQUIPO_TAGS = ("Make", "Model", "Software", "CreatorTool", "ProcessingSoftware", "HostComputer",
               "UniqueCameraModel", "DeviceManufacturer", "DeviceModel", "LensMake", "LensModel")


def _es_equipo(nombre: str, equipo: set[str]) -> bool:
    n = nombre.lower().strip()
    return n in equipo or all(t in EQUIPO_Y_SOFTWARE for t in re.findall(r"[^\W\d_]+", n))


def _ratio(v) -> float:
    try:
        return float(v)
    except (TypeError, ValueError):
        num, den = v
        return float(num) / float(den) if den else 0.0


def _dms(values, ref) -> float | None:
    try:
        d, m, s = (_ratio(x) for x in values)
    except (TypeError, ValueError):
        return None
    dec = d + m / 60 + s / 3600
    return -dec if str(ref).upper() in ("S", "W") else dec


def _xmp(raw) -> dict:
    """Extrae pares simples de un bloque XMP (cuando no hay exiftool)."""
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8", "ignore")
    out: dict = {}
    if not isinstance(raw, str):
        return out
    for tag, val in re.findall(r"<[\w-]+:([\w-]+)>([^<]{1,300})</", raw):
        out.setdefault(f"XMP:{tag}", val.strip())
    for tag, val in re.findall(r'\b[\w-]+:([\w-]+)="([^"]{1,300})"', raw):
        out.setdefault(f"XMP:{tag}", val.strip())
    for tag, body in re.findall(r"<[\w-]+:([\w-]+)>\s*<rdf:(?:Seq|Bag|Alt)>(.*?)</rdf:", raw, re.DOTALL):
        items = [i.strip() for i in re.findall(r"<rdf:li[^>]*>([^<]+)</rdf:li>", body) if i.strip()]
        if items:
            out[f"XMP:{tag}"] = ", ".join(items)[:300]
    return out


def _pillow(path: Path) -> tuple[dict, tuple[float, float] | None]:
    from PIL import ExifTags, Image
    tags: dict = {}
    coords = None
    with Image.open(path) as im:
        tags["Formato"] = im.format
        tags["Tamaño"] = f"{im.width}x{im.height}"
        tags["Modo"] = im.mode
        for k, v in (im.info or {}).items():
            if k in ("xmp", "XML:com.adobe.xmp"):
                tags.update(_xmp(v))
            elif isinstance(v, (str, int, float)) and k not in ("exif", "icc_profile"):
                tags[f"info:{k}"] = str(v)[:300]
        exif = im.getexif()
        for tag_id, v in exif.items():
            tags[ExifTags.TAGS.get(tag_id, str(tag_id))] = v
        try:
            for tag_id, v in exif.get_ifd(EXIF_IFD).items():
                tags[ExifTags.TAGS.get(tag_id, str(tag_id))] = v
        except (KeyError, AttributeError):
            pass
        try:
            gps = exif.get_ifd(GPS_IFD)
        except (KeyError, AttributeError):
            gps = {}
        if gps:
            named = {ExifTags.GPSTAGS.get(k, str(k)): v for k, v in gps.items()}
            for k, v in named.items():
                tags[f"GPS{k}" if not k.startswith("GPS") else k] = v
            lat = _dms(named.get("GPSLatitude"), named.get("GPSLatitudeRef"))
            lon = _dms(named.get("GPSLongitude"), named.get("GPSLongitudeRef"))
            if lat is not None and lon is not None and (lat or lon):
                coords = (round(lat, 6), round(lon, 6))
    clean = {}
    for k, v in tags.items():
        if isinstance(v, bytes):
            v = v.decode("utf-16-le" if k.startswith("XP") else "latin-1", "ignore").strip("\x00 ")
        v = str(v)
        try:  # EXIF guardado en UTF-8 pero leído como latin-1 ("LÃ³pez" → "López")
            v = v.encode("latin-1").decode("utf-8")
        except (UnicodeEncodeError, UnicodeDecodeError):
            pass
        clean[str(k)] = v[:300]
    return clean, coords


def _exiftool(path: Path) -> tuple[dict, tuple[float, float] | None]:
    raw = subprocess.run(["exiftool", "-j", "-n", "-a", "-G1", str(path)],
                         check=False, capture_output=True, text=True, timeout=60).stdout
    tags = (json.loads(raw or "[{}]") or [{}])[0]
    tags = {k: (", ".join(map(str, v)) if isinstance(v, list) else str(v))[:300]
            for k, v in tags.items()
            if not k.startswith(("System:", "ExifTool:")) and k != "SourceFile"}
    # Composite:* ya lleva el signo (S/W negativos); GPS:* va sin signo y depende de *Ref.
    def pick(name: str) -> float | None:
        val = tags.get(f"Composite:{name}") or next(
            (v for k, v in tags.items() if k.endswith(f":{name}")), None)
        if val is None:
            return None
        try:
            f = float(val)
        except (TypeError, ValueError):
            return None
        if f"Composite:{name}" not in tags:
            ref = next((v for k, v in tags.items() if k.endswith(f":{name}Ref")), "")
            if str(ref).upper()[:1] in ("S", "W") and f > 0:
                f = -f
        return f

    lat, lon = pick("GPSLatitude"), pick("GPSLongitude")
    coords = (round(lat, 6), round(lon, 6)) if lat is not None and lon is not None else None
    if coords == (0.0, 0.0):
        coords = None
    return tags, coords


def _blank(v: str) -> bool:
    return not v or not v.strip(" \x00") or set(v.strip()) <= {"0", " ", ":", "."}


def build_ficha(tags: dict) -> dict[str, dict[str, str]]:
    """Agrupa las etiquetas en secciones legibles (la primera aparición gana)."""
    ficha: dict[str, dict[str, str]] = {s: {} for s in SECTIONS}
    for full, val in tags.items():
        name = full.split(":")[-1]
        if _blank(val):
            continue
        for sec, fields in SECTIONS.items():
            if name in fields:
                ficha[sec].setdefault(fields[name], val)
                break
    return ficha


def _clean_name(v: str) -> str | None:
    v = NOISE.sub(" ", v)
    v = EMAIL_RX.sub(" ", URL_RX.sub(" ", v))
    v = re.sub(r"[^\w\s'.-]", " ", v)
    v = " ".join(v.split()).strip(" .-")
    if len(v) < 3 or v.lower() in NOT_NAMES or re.search(r"[0-9]", v):
        return None
    return v[:80]


def identities(tags: dict) -> dict[str, list[str]]:
    """Nombres, correos, teléfonos y webs que aparecen en los metadatos."""
    names: list[str] = []
    emails: list[str] = []
    phones: list[str] = []
    urls: list[str] = []
    equipo = {v.lower().strip() for k, v in tags.items()
              if k.split(":")[-1] in EQUIPO_TAGS and isinstance(v, str) and v.strip()}
    for full, val in tags.items():
        name = full.split(":")[-1]
        if _blank(val) or name in ("Formato", "Tamaño", "Modo"):
            continue
        for m in EMAIL_RX.findall(val):
            if m.lower() not in emails:
                emails.append(m.lower())
        if name in NAME_FIELDS:
            for part in re.split(r"[;,/|]| and | y ", val):
                n = _clean_name(part)
                if n and not _es_equipo(n, equipo) and n not in names:
                    names.append(n)
        if name in ("CreatorWorkTelephone", "CiTelWork", "Contact"):
            phones += [p.strip() for p in PHONE_RX.findall(val) if p.strip() not in phones]
        if name in SECTIONS["autor"] or name in SECTIONS["descripcion"]:
            urls += [u.rstrip(".,;)") for u in URL_RX.findall(val) if u not in urls]
    return {"nombres": names, "correos": emails, "telefonos": phones, "webs": urls}


async def reverse_geocode(http, lat: float, lon: float) -> dict | None:
    """Dirección aproximada del punto donde se tomó la foto (OpenStreetMap Nominatim)."""
    url = f"{NOMINATIM}?format=jsonv2&lat={lat}&lon={lon}&zoom=18&addressdetails=1&accept-language=es"
    try:
        data = await http.get_json(url, headers={"User-Agent": "osint-term/1.0"}, quiet=True)
    except Exception:  # noqa: BLE001
        return None
    if not isinstance(data, dict) or "address" not in data:
        return None
    a = data["address"]
    return {
        "Dirección completa": data.get("display_name", ""),
        "Calle": " ".join(x for x in (a.get("road") or a.get("pedestrian") or "",
                                      a.get("house_number", "")) if x),
        "Barrio": a.get("suburb") or a.get("neighbourhood") or a.get("quarter") or "",
        "Localidad": a.get("city") or a.get("town") or a.get("village") or a.get("hamlet") or "",
        "Municipio": a.get("municipality") or "",
        "Provincia": a.get("province") or a.get("state_district") or a.get("county") or "",
        "Región": a.get("state") or "",
        "Código postal": a.get("postcode") or "",
        "País": a.get("country") or "",
        "Lugar / edificio": data.get("name") or "",
        "Tipo de lugar": f"{data.get('category', '')}/{data.get('type', '')}".strip("/"),
    }


@module("exif", "media", (E.IMAGE,), "EXIF/XMP/IPTC: GPS y dirección, dispositivo, autor, fechas y hashes")
async def run(ent: Entity, http, cfg) -> list[Result]:
    path = Path(ent.value).expanduser()
    if not path.is_file():
        return [result(M, "media", ent, "archivo no encontrado", kind="error")]
    hashes = await asyncio.to_thread(file_hashes, path)
    try:
        if shutil.which("exiftool"):
            tags, coords = await asyncio.to_thread(_exiftool, path)
            tool = "exiftool"
        else:
            tags, coords = await asyncio.to_thread(_pillow, path)
            tool = "Pillow (instala exiftool para ver MakerNotes, IPTC y XMP completos)"
    except Exception as exc:  # noqa: BLE001
        return [result(M, "media", ent, f"No se pudo leer la imagen: {type(exc).__name__}: {exc}",
                       kind="error")]

    out = [result(M, "media", ent, f"Fichero: {path.name} · {path.stat().st_size / 1024:.0f} KB",
                  data={"hashes": hashes, "herramienta": tool}, confidence=99)]
    ficha = build_ficha(tags)
    ids = identities(tags)

    meta_keys = [k for k in tags if not k.startswith(("info:", "Formato", "Tamaño", "Modo", "File:"))]
    if len(meta_keys) <= 3 and not coords:
        hint = ("WhatsApp, Instagram, Facebook o X eliminan los metadatos al enviar la foto"
                if "whatsapp" in path.name.lower() or path.name.lower().startswith(("img-", "img_")) else
                "el archivo se ha limpiado o procede de una red social / captura de pantalla")
        out.append(result(M, "media", ent, "Sin metadatos EXIF relevantes", kind="finding",
                          severity=Sev.INFO, data=tags, confidence=95,
                          note=f"No hay cámara, fecha ni GPS: {hint}. Prueba la búsqueda inversa "
                               "con media.reverse subiendo la imagen."))
    else:
        out.append(result(M, "media", ent, f"Metadatos extraídos ({len(tags)} campos)", kind="finding",
                          severity=Sev.LOW, data=tags, confidence=95))

    # Hallazgos individuales de los campos que identifican a alguien o algo.
    for sec in ("autor", "dispositivo", "software"):
        fields = SECTIONS[sec]
        for full, val in tags.items():
            name = full.split(":")[-1]
            if name in fields and not _blank(val) and name not in ("Orientation", "Flash", "ISO",
                                                                   "FNumber", "ExposureTime"):
                out.append(result(M, "media", ent, f"{fields[name]}: {val[:100]}", kind="finding",
                                  severity=Sev.MED if name in SENSITIVE else Sev.LOW,
                                  data={"campo": full}, confidence=95))

    mapa = None
    if coords:
        lat, lon = coords
        gps = {k: v for k, v in tags.items() if "GPS" in k}
        mapa = {"lat": lat, "lon": lon,
                "google": f"https://www.google.com/maps?q={lat},{lon}",
                "osm": f"https://www.openstreetmap.org/?mlat={lat}&mlon={lon}#map=17/{lat}/{lon}",
                "streetview": f"https://www.google.com/maps/@?api=1&map_action=pano&viewpoint={lat},{lon}",
                "embed": ("https://www.openstreetmap.org/export/embed.html?bbox="
                          f"{lon - 0.004},{lat - 0.0025},{lon + 0.004},{lat + 0.0025}"
                          f"&layer=mapnik&marker={lat},{lon}")}
        out.append(result(M, "media", ent, f"GPS presente: {lat}, {lon}", kind="finding",
                          severity=Sev.HIGH, confidence=95, data={"lat": lat, "lon": lon, "gps": gps},
                          source=mapa["google"]))
        out.append(result(M, "media", ent, "Ver en OpenStreetMap", confidence=95, source=mapa["osm"]))
        out.append(result(M, "media", ent, "Ver en Street View", confidence=90, source=mapa["streetview"]))
        if cfg.get("geocode", True):
            addr = await reverse_geocode(http, lat, lon)
            if addr:
                addr = {k: v for k, v in addr.items() if v}
                mapa["direccion"] = addr
                out.append(result(M, "media", ent,
                                  f"Lugar de la foto: {addr.get('Dirección completa', '')[:160]}",
                                  kind="finding", severity=Sev.HIGH, confidence=85, data=addr,
                                  source="https://nominatim.openstreetmap.org/",
                                  note="Dirección aproximada del punto GPS (geocodificación inversa "
                                       "de OpenStreetMap). Es donde se tomó la foto, no "
                                       "necesariamente donde vive el autor."))

    # Resumen estructurado para el informe HTML.
    out.append(result(M, "media", ent, "Ficha de la imagen", confidence=95,
                      data={"ficha": {"archivo": {"Nombre": path.name,
                                                  "Tamaño": f"{path.stat().st_size / 1024:.0f} KB",
                                                  "Resolución": tags.get("Tamaño") or next(
                                                      (v for k, v in tags.items()
                                                       if k.endswith(":ImageSize")), ""),
                                                  "MD5": hashes.get("md5", ""),
                                                  "SHA-256": hashes.get("sha256", ""),
                                                  "Lector": tool},
                                      **{s: v for s, v in ficha.items() if v}},
                            "titulos": TITLES, "mapa": mapa, "identidades": ids,
                            "total_campos": len(tags)}))

    # Entidades descubiertas: el orquestador puede investigarlas en el siguiente nivel.
    for n in ids["nombres"]:
        out.append(result(M, "media", ent, f"Persona en metadatos: {n}", kind="entity",
                          entity=Entity(E.PERSON, n), confidence=70))
    for m in ids["correos"]:
        out.append(result(M, "media", ent, f"Correo en metadatos: {m}", kind="entity",
                          entity=Entity(E.EMAIL, m), confidence=90))
    for p in ids["telefonos"]:
        if (pe := Entity.maybe(E.PHONE, p)):
            out.append(result(M, "media", ent, f"Teléfono en metadatos: {p}", kind="entity",
                              entity=pe, confidence=85))
    for u in ids["webs"]:
        if (ue := Entity.maybe(E.URL, u)):
            out.append(result(M, "media", ent, f"Web en metadatos: {u}", kind="entity",
                              entity=ue, confidence=80))
    out.append(result(M, "media", ent, f"SHA-256 {hashes['sha256'][:16]}…", kind="entity",
                      entity=Entity(E.HASH, hashes["sha256"]), confidence=99))
    return out
