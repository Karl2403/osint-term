# Informe HTML autocontenido de un job

Generador: `osint/report/informe.py`. Plantilla: `osint/report/templates/informe.html`.
Comando: `python -m osint.report build --job <id>` (alias `report:build`).

## Parte 1 · Esqueleto y CSS

### Modelo de datos

Un *job* es un directorio de salida de `Reporter` (`out/<objetivo>-<YYYYMMDD-HHMMSS>/`) con
`report.json` (o, si el job no se cerró, `results.jsonl`). El identificador del job es el nombre
del directorio. `DEMO` apunta a `fixtures/jobs/DEMO/`, un job completo para iterar sin gastar APIs.

El generador normaliza el job al esquema `osint-informe/1`, que va entero en un único bloque:

```html
<script type="application/json" id="osint-data">{ "schema": "osint-informe/1", … }</script>
```

| clave        | contenido                                                                 |
|--------------|---------------------------------------------------------------------------|
| `schema`     | versión del esquema (`osint-informe/1`)                                   |
| `job`        | id, objetivo, tipo, estado, fechas, perfil, puntuación, miniatura         |
| `entities`   | `Entity` deduplicadas: `{key, type, value, depth, parent, source}`        |
| `findings`   | `Result`: `{id, module, provider, category, kind, title, entity, severity, confidence, source, source_url, source_kind, retrieved_at, note, explanation, data, ts, section}` |
| `edges`      | `{source, target, rel, module}`; de `graph.json` o derivadas de `parent`   |
| `images`     | `{id, label, data_uri, w, h, sha256}` (data URI JPEG, lado ≤ 1200 px, q80) |
| `geo`        | `{lat, lon, heading, label, source}` o `null`                             |
| `coverage`   | por módulo: `status` (ejecutado, omitido, fallido), `motivo`, resultados, errores, `sin_fuente` |
| `sections`   | id → contador, en el orden fijo del informe                               |

El JS lee solo de ese bloque. Nunca `fetch`, nunca XHR, nunca `<img src="http…">`.

### Procedencia

Cada hallazgo del informe lleva `source_url`, `source_kind` y `retrieved_at`.

- `url`: recurso externo `http(s)` realmente consultado (la consulta del buscador, el endpoint
  que respondió, la página encontrada).
- `local`: producido por el propio análisis; `local://<módulo>` o el `file://` del archivo analizado.
- `derived`: calculado desde otro hallazgo; `source_url` es `finding:<id>` y el origen debe existir.

`retrieved_at` (de `ts`) es obligatorio en los tres. Sin `source_url` válida, o con un
`source_kind` que no case con ella, el hallazgo no entra al informe: se cuenta en
`coverage[].sin_fuente` del módulo. No se rellena con la home del servicio. Las filas `error` y
`skipped` no son hallazgos: van a Cobertura con su motivo.

### Esqueleto

```
<!DOCTYPE html><html lang="es" data-theme="light">
<head> meta charset · viewport · CSP · <title> · <style>…</style> </head>
<body>
  <a class="skip" href="#main">Saltar al contenido</a>
  <header id="top">  miniatura · entidad · tipo · puntuación · estado · acciones </header>
  <div class="layout">
    <nav id="side" aria-label="Secciones">  lista con contadores por sección </nav>
    <main id="main">
      <div class="toolbar"> buscador · filtro confianza · filtro proveedor </div>
      <section id="s-…" class="sec"> … 17 secciones … </section>
    </main>
  </div>
  <dialog id="lightbox"> … </dialog>
  <noscript> aviso: los datos están en el bloque JSON </noscript>
  <script type="application/json" id="osint-data">…</script>
  <script>…</script>
</body></html>
```

CSP en `<meta http-equiv="Content-Security-Policy">`:
`default-src 'none'; img-src data:; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'none'; form-action 'none'; base-uri 'none'`.
Así, aunque un valor se colara como etiqueta, el navegador no podría cargar nada de fuera.

### CSS

- Variables en `:root` y `[data-theme=dark]`: `--bg --fg --muted --card --line --accent --ok --warn --bad --mark`.
  Contrastes ≥ 4.5:1 en texto normal en ambos temas (AA).
- Tipografía del sistema (`system-ui`, `ui-monospace`): cero fuentes externas.
- Layout: grid `260px 1fr`; la barra lateral es `position: sticky`. Por debajo de 900 px pasa a una sola columna.
- Componentes: `.card`, `.kv` (tabla clave/valor), `.chip` (confianza, proveedor, severidad),
  `.copy` (botón copiar), `.thumb`, `mark.hit` (resaltado de búsqueda), `.hidden`.
- Foco visible: `:focus-visible { outline: 3px solid var(--accent); outline-offset: 2px }`.
- `prefers-reduced-motion` desactiva transiciones. `prefers-color-scheme` fija el tema inicial.
- Iconos: caracteres Unicode o SVG inline; ninguna fuente de iconos.

## Parte 2 · Secciones

Orden fijo, cada una es un `<section id="s-<id>" aria-labelledby>` con su `<h2>`, y en la barra
lateral un enlace con su contador. Un hallazgo cae en una sección por su módulo
(`email.* → email`, `media.reverse → inversa`, `face* → rostro`…); lo que no encaja va a *Evidencias*.

| # | id            | Sección               | Contenido                                                                 |
|---|---------------|-----------------------|---------------------------------------------------------------------------|
| 1 | `resumen`     | Resumen               | objetivo, estado, duración, severidades, 5 hallazgos más graves           |
| 2 | `identidad`   | Identidad probable    | entidades `person` ordenadas por confianza, alias y fuentes               |
| 3 | `rostro`      | Rostro                | resultados `face*`: candidatos, consenso, proveedores                     |
| 4 | `imagen`      | Imagen y metadatos    | imágenes del job (lightbox) y EXIF / metadatos de documento               |
| 5 | `geo`         | Geolocalización       | mapa en lienzo propio + enlaces Maps, Street View, SunCalc                |
| 6 | `inversa`     | Búsqueda inversa      | coincidencias de `media.reverse` por proveedor                            |
| 7 | `email`       | Email                 | `email.*`: validez, brechas, servicios                                    |
| 8 | `telefono`    | Teléfono              | `phone.*`                                                                 |
| 9 | `usernames`   | Usernames             | `username.*` y entidades `username` / `social`                            |
|10 | `dominios`    | Dominios e IP         | `dns.* web.* ip.* asn.* url.* intel.*`                                    |
|11 | `empresa`     | Empresa               | `company.*`                                                               |
|12 | `grafo`       | Grafo de relaciones   | grafo en `<canvas>` con disposición determinista + lista de aristas       |
|13 | `cronologia`  | Cronología            | todos los resultados ordenados por `ts`                                   |
|14 | `evidencias`  | Evidencias            | tabla completa de hallazgos con fuente, confianza y datos crudos           |
|15 | `cobertura`   | Cobertura             | módulos ejecutados, resultados, errores, sin cliente                      |
|16 | `metodologia` | Metodología y legal   | texto fijo: fuentes abiertas, limitaciones, base legal, uso responsable   |
|17 | `anexo`       | Anexo técnico         | esquema, versión, hash SHA-256 del bloque de datos, meta del job          |

### Cabecera

Miniatura (primera imagen del job o inicial del objetivo), valor y tipo de la entidad, puntuación
0–100 y estado del job (`cerrado`, `abierto`, `con errores`). La puntuación es determinista:
`min(100, Σ peso(severidad) · confianza/100)` con pesos crit 25, high 12, medium 5, low 2, info 0.5.

### Mapa

`<canvas>` propio sin teselas: retícula de lat/lon cada 15°, contorno simplificado de la
proyección equirectangular (marco y ecuador/meridiano 0), marca en la posición, recuadro con
coordenadas en decimal y DMS, y flecha de rumbo si hay `heading` (GPSImgDirection). Debajo, enlaces
externos (navegación, no recursos): Google Maps, Street View (`map_action=pano`) y SunCalc.
**Degradación**: si no hay `<canvas>` o falla el dibujo, queda el recuadro con coordenadas y enlaces,
que se renderiza siempre en HTML.

### Grafo

`<canvas>` con disposición radial por profundidad (BFS desde la semilla, nodos ordenados por clave,
ángulo fijo): mismo job → mismo dibujo. Siempre se acompaña de la lista de aristas en tabla, que es
la **degradación** si el lienzo falla.

### Valores

Cada valor de terceros va en un `<span class="v">` con botón `Copiar` (`navigator.clipboard`, con
alternativa `execCommand('copy')` sobre un `<textarea>` temporal). Los filtros por confianza
(≥ 0/40/60/80) y por proveedor ocultan filas en todas las secciones y actualizan los contadores.

## Parte 3 · JS e impresión

### JS

Un solo `<script>` inline, sin dependencias. Flujo:

1. `JSON.parse(document.getElementById('osint-data').textContent)`; si `schema` no es
   `osint-informe/1` se muestra aviso y se intenta igualmente.
2. Construcción del DOM **solo con `createElement` + `textContent`/`setAttribute`**. Nunca
   `innerHTML` con datos. Los `href` externos pasan por `safeHref` (solo `http:`/`https:`), y los
   `src` de imagen solo aceptan `data:image/`.
3. Buscador: normaliza (minúsculas, sin acentos), oculta filas sin coincidencia y envuelve las
   coincidencias en `<mark class="hit">` recorriendo nodos de texto (sin `innerHTML`). `Esc` limpia.
4. Filtros de confianza y proveedor combinados con el buscador; contadores de la barra lateral
   reflejan lo visible.
5. Lightbox con `<dialog>`: abre al pulsar una imagen, `Esc` y botón cierran, el foco vuelve al
   origen.
6. Tema claro/oscuro: botón con `aria-pressed`, preferencia en `localStorage` si está disponible
   (en `file://` puede no estarlo; se ignora el error).
7. Mapa y grafo dentro de `try/catch`: si fallan, se oculta el lienzo y queda la degradación.

### Escapado

- En Python el JSON se serializa con `sort_keys=True, ensure_ascii=False` y después se sustituyen
  `<`, `>`, `&`, U+2028 y U+2029 por `\u003c`, `\u003e`, `\u0026`, `\u2028`, `\u2029`. Así un valor
  `</script><script>…` no puede cerrar el bloque.
- Lo poco que Python pone directamente en HTML (`<title>`) pasa por `html.escape`.
- En JS todo valor entra como texto. Test: una entidad `<script>alert(1)</script>` aparece literal.

### Determinismo

Mismo job → mismos bytes: sin `time.now()` (la fecha sale de `generated`/`ts` del job), claves
ordenadas, listas ordenadas por claves estables, imágenes recodificadas con Pillow con parámetros
fijos y sin metadatos. Nombre de archivo:
`<tipo>-<valor-slug>-<YYYYMMDD-HHMM>.html` con la fecha de cierre del job.

### Impresión

"Exportar PDF" llama a `window.print()`. `@media print`:

- `@page { size: A4; margin: 14mm 12mm }`.
- Oculta barra lateral, toolbar, botones y lightbox; tema claro forzado.
- `section.sec { break-before: page }` (salvo la primera); `break-inside: avoid` en tarjetas y filas.
- Las filas ocultas por filtros siguen ocultas: se imprime lo que se ve.
- Enlaces externos muestran la URL tras el texto (`a.ext::after { content: " (" attr(href) ")" }`).
- Los lienzos se imprimen como están (el navegador los rasteriza).

### Tests (`tests/test_informe.py`)

- El HTML no contiene URLs externas de recursos (`src=`, `href=` de `link`, `url(`, `@import`
  con `http`), y no aparece `fetch(` ni `XMLHttpRequest`.
- Una entidad `<script>alert(1)</script>` no produce etiqueta `<script>` adicional y el dato se
  conserva literal tras `JSON.parse`.
- Abre sin red: se parsea con `html.parser` sin recursos externos, la CSP prohíbe conexiones y el
  bloque JSON es válido; si hay un navegador headless disponible, además se abre con la red bloqueada.
- Determinismo: dos generaciones del mismo job dan bytes idénticos.
