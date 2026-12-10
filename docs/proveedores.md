# Proveedores de osint.face

Las fixtures crudas contienen páginas públicas de terceros y se guardan solo como muestra de parseo.

## yandex

1. `POST https://yandex.com/images/search?rpt=imageview&format=json&request={"blocks":[{"block":"b-page_type_search-by-image__link"}]}`
   con multipart `upfile=("blob", recorte, "image/jpeg")` → JSON con `blocks[0].params.cbirId`.
   Con `rpt`/`format` como campos del formulario Yandex ignora la imagen y devuelve una búsqueda vacía.
2. `GET https://yandex.com/images/search?rpt=imageview&cbir_id=<cbirId>&cbir_page=sites` → HTML de resultados.
3. `parse_yandex()` lee el JSON del `data-state` del bloque `ImagesApp`: `initialState.cbirSites.sites[]`.
   Sin puntuación: `score = None`. Fixture: `fixtures/raw_yandex.html`.
