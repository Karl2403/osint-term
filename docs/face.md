# osint.face — detección y recorte de caras

`python -m osint.face <imagen> --out salida/` (requiere `pip install -e .[face]`).

- [x] **Etapa 1 — detección y recorte, local.** Haar cascade frontal de OpenCV (4.x: en 5.x
  el cascade ya no viene en el paquete principal). Por cara: `bbox`, `lado`, `nitidez`
  (varianza del laplaciano), `calidad` 0-100, `utilizable` (lado ≥ 128 px y nitidez ≥ 20),
  `sujeto` (la de mayor calidad) y `recorte` (margen 25 %, 512×512, JPEG 95).
  Fixture `fixtures/dos_personas.jpg`: compuesta a partir de la foto "astronaut" de
  scikit-image (NASA, dominio público).
- [ ] Etapa 2 — búsqueda facial en proveedores externos: no implementada.
- [ ] Etapa 3 — proveedores con clave/navegador: no implementada.
- [ ] Etapa 4 — pivotes de identidad y biblioteca de embeddings: no implementada.
