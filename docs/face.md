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
- [ ] Etapa 4 — pivotes de identidad y biblioteca de embeddings: no implementada.
