# 0002 — Proveedor PimEyes

**Premisas del encargo que no existían en el código (2026-12-15).** `Match.bloque` con
sitios/similares/entidad y la sección `parecidos` del informe no existían. Se crean:
`BLOQUES = (sitios, cara, similares, entidad)`; sin `bloque`, un match es "sitios". La sección
`parecidos` se añade a `report/informe.py` y su renderizador a `informe.html`.

**Decisiones.**
- Sin cookies guardadas → `Skipped` (punto 2 del encargo), aunque el criterio de aceptación habla
  de "sin sesión → N bloqueadas": se entiende como sesión de cuenta gratuita.
- `PIMEYES_KEY`: la API oficial no tiene esquema público. No se inventa un cliente; la clave no
  desvía del navegador. Ver docs/face.md.
- Páginas `bloqueado` (origen = URL de resultados de pimeyes.com) nunca suben a banda alta ni
  aportan texto para nombres.
- Miniaturas del informe como enlaces, no `<img>`: el informe es autocontenido sin recursos externos.
- `fixtures/raw_pimeyes.html` no se ha podido capturar (captcha de Cloudflare, sesión manual): los
  tests contra captura real se saltan con motivo; el resto usa HTML sintético declarado como tal.
