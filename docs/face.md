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
- [ ] **Etapa 3 — proveedores con clave/navegador: solo PimEyes hecho** (facecheck y lenso siguen
  como hueco "sin cliente implementado").
  - **NO VERIFICADO CONTRA EL SITIO REAL.** Hasta que exista `fixtures/raw_pimeyes.html`, el parser
    y los pasos del navegador son suposiciones; los tests de fixture se saltan.
  - **PimEyes (`osint/face_pimeyes.py`, extra `pip install -e .[face-browser] && playwright install chromium`).**
    Playwright síncrono en un hilo propio, chromium 1440×900, un solo UA, 60 s de reloj por
    búsqueda, una búsqueda por recorte y ejecución. Navegador cerrado en `finally`.
  - **Sesión (opcional):** `osint --pimeyes-login` abre el navegador visible con un perfil
    persistente (`datos/pimeyes_perfil/`), esperas a entrar a mano y guarda las cookies en
    `datos/pimeyes_sesion.json` (ignorado por git, permisos 600). **Sin cookies se busca igual**:
    todos los `Match` salen con `bloqueado=True` y `source_page` = URL de resultados. Una cookie
    caducada (muro de login sin resultados) degrada a ese camino. `Skipped` solo si no hay ni
    resultados ni formulario: captcha, muro de login, límite diario, tiempo agotado, o sin
    playwright ("sin navegador: …") salvo que exista el crudo en caché. En `search()` un proveedor con
    coincidencias bloqueadas cuenta como `used` con motivo "sin sesión: orígenes bloqueados" y el
    job queda `partial`.
  - **Qué necesita pago y qué no:**
    | | sin cookies / cuenta gratuita | cuenta con desbloqueo de pago |
    |---|---|---|
    | nº de coincidencias y miniaturas | sí | sí |
    | dominio y URL de origen | **no** (`bloqueado=True`, `source_page` = URL de resultados) | sí |
    PimEyes ofrece "Unlock access to current search results for 17.99 EUR"; sin él, el informe
    muestra el recuento, el enlace de resultados y la nota "orígenes tras pago". No se inventan dominios.
  - **Flujo:** POST multipart de la imagen desde la página `https://pimeyes.com/en` (el navegador
    rellena `input[type=file]`); redirige a `/en/search/<hash>?faces=<token>`. El token `faces` se
    guarda en `datos/raw/pimeyes_<sha1(recorte)>.json` y reconsultar esa URL devuelve los mismos
    resultados sin volver a subir. Ruta real del formulario (`/en/search` o `/api/search/new`):
    **sin verificar**, hay que mirarla en la pestaña Red del navegador.
  - **Caché:** si existe `datos/raw/pimeyes_<sha1>.html` se parsea sin navegar. Si el crudo es de
    una búsqueda sin sesión y ahora hay sesión, se reutiliza el token (no se vuelve a subir).
  - **Captcha de Cloudflare / límite diario gratis:** se declaran, no se rodean:
    `skipped` / "captcha o bloqueo (pimeyes)" o "límite diario de búsquedas gratis (pimeyes)".
  - **`PIMEYES_KEY` (API oficial): NO implementada.** Son dos caminos distintos y el de la API
    no existe aquí (esquema no público); la clave no cambia el camino del navegador.
  - **Modelo:** cada `Match` lleva `bloque="cara"`, `provider="pimeyes"`, `bloqueado`, `angulo` si el
    sitio lo etiqueta y `score` solo si lo da. En el consenso, una página "cara" legible con score
    vacío o ≥ `face.cara_min` (70) sube el clúster a banda `alta`; el clúster conserva `bloque="cara"`
    y el orden es sitios > cara > similares > entidad. Las páginas bloqueadas no suben banda.
    Un nombre apoyado solo por caras queda `candidata`, nunca `afirmada`.
  - **Informe:** sección `parecidos`, subapartado "Misma cara (PimEyes)" con recuento, miniaturas
    (como enlaces: el informe no carga recursos externos) y, si hay bloqueo, enlace de resultados.
  - **Bloques:** `pimeyes` emite siempre `bloque="cara"`; yandex, tineye y las PagesIncluding de
    bing emiten `"sitios"` (son duplicados); un `Match` sin `bloque` cae en `"similares"`. Una cara
    solo sube a banda `alta` con score ≥ `cara_min`; cara legible sin score → `media`.
  - **`--capture`:** `python -m osint.face_pimeyes --capture <imagen>` (o con `PIMEYES_KEY` +
    `PIMEYES_API_URL`, vuelca además `fixtures/raw_pimeyes_api.json`; la autenticación Bearer es
    una suposición). Va dentro del navegador visible, con el perfil y las cookies de
    `--pimeyes-login`, y espera a que la rejilla tenga ≥ 1 tarjeta antes de volcar
    `fixtures/raw_pimeyes.html`. **La primera captura necesita resolver a mano el reto de
    Cloudflare una vez.** Sin httpx para la web.
  - **Miniatura borrosa vs nítida:** sin captura no se sabe si el `src` es el mismo (el desenfoque
    sería CSS). Está sin comprobar. Queda `face.dhash` (9×8) listo y probado contra desenfoque
    sintético, pero no se aplica a las bloqueadas hasta confirmar el `src` con el fixture.
  - **Vía normal de CLI:** `osint --face <imagen> --providers pimeyes` (no `python -m osint.face`,
    que carga `face.py` como `__main__` y duplica `Skipped`; `search()` atrapa ambas clases).
  - **Sin navegador:** solo hay resultados si existe el crudo en `datos/raw/pimeyes_<sha1>.html`;
    sin navegador ni crudo no hay nada que mostrar y queda `skipped`.
  - **Estado del parser:** `parse_pimeyes` es heurístico (tarjetas = miniaturas https; origen =
    enlace externo en la tarjeta). No hay `fixtures/raw_pimeyes.html` todavía: los tests contra
    captura real se saltan hasta ejecutar `python -m osint.face_pimeyes --capture
    fixtures/jobs/DEMO/images/retrato_sintetico.png` con sesión y sin captcha.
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
