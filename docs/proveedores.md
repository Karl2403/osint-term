# Proveedores de osint.face

Las fixtures crudas contienen páginas públicas de terceros y se guardan solo como muestra de parseo.

## yandex

1. `POST https://yandex.com/images/search?rpt=imageview&format=json&request={"blocks":[{"block":"b-page_type_search-by-image__link"}]}`
   con multipart `upfile=("blob", recorte, "image/jpeg")` → JSON con `blocks[0].params.cbirId`.
   Con `rpt`/`format` como campos del formulario Yandex ignora la imagen y devuelve una búsqueda vacía.
2. `GET https://yandex.com/images/search?rpt=imageview&cbir_id=<cbirId>&cbir_page=sites` → HTML de resultados.
3. `parse_yandex()` lee el JSON del `data-state` del bloque `ImagesApp`: `initialState.cbirSites.sites[]`.
   Sin puntuación: `score = None`. Fixture: `fixtures/raw_yandex.html`.

## tineye

`POST https://tineye.com/api/v1/result_json/?sort=score&order=desc` con multipart `image=("blob.jpg", recorte, "image/jpeg")`
→ JSON directo (un paso), primera página (10 imágenes). `parse_tineye()`: un Match por `matches[].backlinks[]`,
`score` = `matches[].score`. Fixture: `fixtures/raw_tineye.json`.
Límite conocido: solo se parsea la primera página de TinEye (10 imágenes), lo que topa el recall; no se amplía por ahora.

Bing (descartado, 2026-12-10): `/images/searchbyimage/upload` da 404; la subida de su web
(`/images/search?view=detailv2&iss=sbiupload`) redirige a una búsqueda web de texto del nombre reconocido,
sin coincidencias visuales fuera de su visor en JavaScript.
