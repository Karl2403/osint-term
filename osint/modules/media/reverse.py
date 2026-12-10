from __future__ import annotations

from urllib.parse import quote

from ...core.models import E, Entity, Result, Sev, result
from ...core.registry import module

M = "media.reverse"
BY_URL = {
    "Google Lens": "https://lens.google.com/uploadbyurl?url={u}",
    "Yandex": "https://yandex.com/images/search?rpt=imageview&url={u}",
    "Bing Visual": "https://www.bing.com/images/search?view=detailv2&iss=sbi&q=imgurl:{u}",
    "TinEye": "https://tineye.com/search?url={u}",
    "SauceNAO": "https://saucenao.com/search.php?url={u}",
}
UPLOAD = {
    "Google Lens": "https://lens.google.com/",
    "Yandex Imágenes": "https://yandex.com/images/",
    "Bing Visual": "https://www.bing.com/visualsearch",
    "TinEye": "https://tineye.com/",
    "PimEyes (caras)": "https://pimeyes.com/en",
}


@module("reverse", "media", (E.IMAGE, E.URL), "Búsqueda inversa de imagen (enlaces preparados)")
async def run(ent: Entity, http, cfg) -> list[Result]:
    if ent.type is E.URL and not ent.value.lower().split("?")[0].endswith(
            (".jpg", ".jpeg", ".png", ".webp", ".gif", ".bmp")):
        return []
    if not ent.value.startswith("http"):
        return [result(M, "media", ent, f"Sube la imagen en {name}", source=url, severity=Sev.INFO,
                       note="Es un archivo local: ábrelo en el buscador y súbelo para encontrar "
                            "dónde más aparece publicada.")
                for name, url in UPLOAD.items()]
    u = quote(ent.value, safe="")
    return [result(M, "media", ent, f"Buscar en {name}", source=url.format(u=u), severity=Sev.INFO)
            for name, url in BY_URL.items()]
