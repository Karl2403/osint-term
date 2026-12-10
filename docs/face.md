# osint.face — detección y recorte de caras

`python -m osint.face <imagen> --out salida/` (requiere `pip install -e .[face]`).

- [x] **Etapa 1 — detección y recorte, local.** Haar cascade frontal de OpenCV (4.x: en 5.x
  el cascade ya no viene en el paquete principal). Por cara: `bbox`, `lado`, `nitidez`
  (varianza del laplaciano), `calidad` 0-100, `utilizable` (lado ≥ 128 px y nitidez ≥ 20),
  `sujeto` (la de mayor calidad) y `recorte` (margen 25 %, 512×512, JPEG 95).
  Fixture `fixtures/dos_personas.jpg`: compuesta a partir de la foto "astronaut" de
  scikit-image (NASA, dominio público).
- [ ] **Etapa 2 — NO HECHA. Solo el motor de resultados; ningún proveedor devuelve matches.**
  - `Match` (TypedDict), `Provider` (Protocol), registro `PROVIDERS` y flag `--providers`.
  - `fetch(url)`: reintenta solo 429/5xx (respeta `Retry-After`), un único user-agent,
    403/CAPTCHA sin reintento; cuerpo crudo en `datos/raw/<sha1>.html`. `check_fetch`
    convierte el fallo en `Skipped` con motivo (`red: …`, `captcha`, `http N`).
  - `consensus()`: score 0-100 con banda por página, deduplicación por URL canónica y
    pHash (≤ 6 bits, mismo dominio), clústeres por dominio con sus `source_page`;
    dominio en 2+ proveedores = `alta`, en uno = `baja`.
  - Cobertura por proveedor (`used` / `skipped` + motivo); con algún `skipped` el job
    queda en `partial`, nunca en `failed`. Informe en `<out>/informe.json`.
  - Búsqueda inversa con la imagen completa: enlaces de `media.reverse` en
    `busqueda_inversa_manual`.
  - **No incluye** proveedores de búsqueda facial (Yandex con recorte, search4faces):
    pedidos por `--providers`, quedan `skipped` / "proveedor no disponible".
- [ ] Etapa 3 — proveedores con clave/navegador: no implementada.
- [x] **Etapa 4 v1 — nombre candidato y pivotes (`osint/face_pivot.py`).**
  `python -m osint.face <imagen> --depth 2 --budget 20 [--offline]`.
  - `extract_name(raw)`: candidatos `(valor, fuente)` desde og:title, `<title>`,
    og:description, h1-h3, títulos de resultados de proveedor (TinEye/Yandex) y slug de la
    URL; ordenados por nº de páginas distintas que los apoyan.
  - `build_person(raw, source_page)`: entidad `person` candidata con aristas `appears_in`
    (página donde aparece la cara y el nombre) y `same_as` (slug de la URL = nombre, o
    variante que contiene el nombre completo), cada una con su justificación.
  - `is_known_person(name)`: **filtro de figura pública, único sitio donde vive.** Resuelve
    contra `datos/personas_conocidas.json` (sembrado con la persona del fixture); con red,
    consulta Wikidata (humano, P31=Q5, artículo en 20+ wikis) y amplía el fichero. Si no
    pasa: cobertura `skipped` / "no es figura pública verificable" y no hay pivotes.
  - `enqueue_pivots(entity, config)`: módulos de `registry.select` para el tipo de la
    entidad (hoy `person.search`), con `depth` y `budget`. `run_pivots(job)`: las
    peticiones leen primero `datos/raw/<sha1(url)>.html` y solo salen a red si falta el
    crudo y no hay `--offline`; sin resultados o con error, cobertura y sigue.
  - Sin `--providers`, los crudos de proveedor se localizan por sha1 del recorte en
    `datos/raw/indice_caras.json` o `fixtures/raw_index.json`.
- [ ] **Pendiente — memoria de caras (`memory.py`):** `save_embedding(face_id, vec)` y
  `search(vec, k)` sobre SQLite con sqlite-vec, similitud coseno. No implementada.
