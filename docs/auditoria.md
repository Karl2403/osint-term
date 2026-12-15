# Auditoría — osint-term 0.3.0

Fecha: 2026-12-10. Hecha sin modificar código de la aplicación (solo se instalaron en `.venv`
las herramientas de auditoría `pip-audit`, `ruff` y `coverage`).

## 1. Stack y arranque

| Elemento | Estado |
|---|---|
| Lenguaje | Python 3.14.10 (`requires-python >= 3.11`) |
| Empaquetado | `pyproject.toml` (setuptools), entrada `osint = osint.cli:main` |
| Dependencias | httpx[socks], dnspython, rich, networkx, pyyaml, jinja2, pillow, phonenumbers, pypdf, pydot |
| Interfaz | CLI (`osint/cli.py`) + TUI guiada (`osint/tui.py`) |
| Concurrencia | asyncio en un solo proceso (`core/runner.py`), sin cola ni workers |
| Persistencia | Ninguna base de datos. Caché HTTP en disco (`.osint-cache/`), informes en `out/` |
| Herramienta externa | `exiftool` (instalado en el sistema) |
| ¿Arranca? | **Sí.** Instala, arranca y genera JSON/CSV/MD/HTML |
| Control de versiones | **El directorio no es un repositorio git.** No hay CI (`.github/` no existe) |

## 2. Inventario de módulos (44 ficheros, 42 módulos registrados)

Probado en vivo, en modo pasivo y perfil `quick`, contra objetivos reservados para pruebas:
`example.com`, `test@example.com`, `+34600000000`, `8.8.8.8` y `zz_test_user_000`.

| Módulo | Estado | Observaciones |
|---|---|---|
| dns.records, dns.whois (RDAP), dns.subdomains | Funciona | |
| dns.axfr, dns.takeover | Sin probar | Activos: solo en el perfil `full` |
| dns.securitytrails | Funciona con clave | Clave vacía: no se ejecuta |
| web.headers, web.tls, web.urlscan, web.dorks | Funciona | |
| web.files, web.exposed | Sin probar | Activos |
| **web.wayback** | **Roto** | Se agota el tiempo: 3 reintentos × 60 s superan `module_timeout`=150 s; además tiene una variable sin usar (`code`) |
| ip.internetdb, ip.geo, ip.rdap, asn.ripe | Funciona | |
| ip.ports | Sin probar | Activo |
| ip.shodan, ip.censys, ip.abuseipdb, intel.virustotal, leak.intelx, email.breaches (HIBP) | Funciona con clave | Las 10 claves de `keys.yaml` están **vacías**: estos módulos se omiten |
| email.validate, email.gravatar, email.xposedornot | Funciona | |
| email.smtp | Sin probar | Activo |
| email.holehe | Funciona | Usa la librería holehe real (~120 checks) con `_Recorder`, que apunta el endpoint de cada petición. Sin holehe instalado degrada al catálogo `data/registros.json`. Cada positivo lleva como `source` el último endpoint de su check; sin petición registrada queda sin fuente y con `data.motivo_sin_fuente` |
| username.enumerate | Funciona | 26 sitios en `data/sites.json`. Sin falsos positivos con un alias inexistente |
| username.github | Funciona | |
| phone.info | Funciona | libphonenumber: país, tipo y operadora |
| person.search, company.registry, leak.dorks | Funciona | Generan enlaces/dorks; no extraen datos |
| leak.github | Funciona con clave | |
| media.exif | Funciona | Ampliado en esta sesión: ficha, geocodificación inversa y corrección del signo GPS |
| media.docmeta | Funciona | PDF/Office/ODF. Sin tests |
| media.reverse | Funciona | Solo enlaces manuales a buscadores inversos |
| url.analyze, hash.lookup, crypto.address | Sin probar | |
| Vídeo | **No existe** | |

## 3. Dependencias

- `pip-audit`: **no se encontraron vulnerabilidades conocidas**.
- Hay restos de una instalación interrumpida (`~sint_term-0.3.0.dist-info` en `site-packages`); conviene borrarlos.
- No hay fichero de versiones fijadas (lock): las dependencias solo tienen cota mínima.

## 4. Secretos, endpoints y TODOs

- `keys.yaml` y `config.yaml` están en `.gitignore`, todas las claves están vacías y no hay
  secretos en el código. Falta `.env.example`: las claves van en YAML, no en variables de entorno.
- No hay TODO/FIXME en el código.
- Endpoints muertos: ninguno detectado en los módulos probados. `web.archive.org` (CDX) responde
  muy lento, que no es lo mismo que estar caído.

## 5. Errores, timeouts y reintentos

Bien resuelto en `core/http.py`:
- Un único cliente HTTP compartido por todos los módulos.
- Timeout global y por petición.
- Reintentos en 429/502/503/504 con `Retry-After`; no reintenta 401/403/404.
- Limitador por host y caché por URL.

Pendiente:
- Los reintentos no tienen jitter y no hay presupuesto de concurrencia por proveedor.
- El presupuesto de tiempo de cada módulo no cuadra con el de sus peticiones (caso `web.wayback`).
- Los módulos que necesitan clave se omiten **sin dejar rastro en el informe**: solo aparecen
  en `osint --keys`. No hay un estado `skipped` visible.
- Logs: no hay logs estructurados, solo la salida de `rich` y `results.jsonl`.

Regla de procedencia (informe):
- Un hallazgo entra al informe solo con `source` válido y `retrieved_at`; el kind (`url`, `local`,
  `derived`) lo fija el módulo o `core/runner.py::default_source`. Lo demás va a `coverage[].sin_fuente`.
- `person.search`: `source` es la URL de la consulta realmente lanzada (con `?q=`); si hubo dos
  intentos, la última. Los hits conservan la página encontrada y añaden `data.consulta`.
- `email.holehe`: `source` es el endpoint concreto de la última petición del check que dio positivo,
  nunca la home ni el dominio del servicio. El resumen lleva el último endpoint de la ejecución.
- Sin URL real, `source=None`: no se rellena. Las filas `error` y `skipped` no llevan `source`.

## 6. Calidad y tests

- `pytest`: **30/30 en verde** (sin red).
- Cobertura: **36 %**. `tui.py` está al 0 % y la mayoría de módulos entre el 10 y el 25 %,
  porque solo se prueba que importan, no lo que hacen.
- `ruff` (E, F, B): 593 líneas largas (el proyecto usa 100+ columnas), 2 `zip()` sin `strict`
  y 1 variable sin usar. No hay configuración de ruff ni de mypy.
- No hay typecheck.

## 7. Diferencia con la arquitectura objetivo

| Pedido | Hoy | Comentario |
|---|---|---|
| API HTTP tipada, cola y workers (Celery/RQ), tabla `jobs` | CLI con asyncio | Reescritura completa: pasa de herramienta de terminal a servicio |
| Pydantic en todas las fronteras | dataclasses | Migración asumible |
| Caché, rate limit, reintentos | Ya existen | Faltan jitter y presupuesto por proveedor |
| Esquema `Entity`/`Finding`/`Edge` con `source_url` y `retrieved_at` obligatorios | `Entity`/`Result` sin aristas tipadas | Migración asumible |
| OpenTelemetry, S3 | No | Excesivo para una herramienta local |
| HTML autocontenido | Plantilla Jinja con un mapa remoto | Asumible: datos JSON embebidos, JS inline, mapa sin conexión |

## 8. Fuera de alcance

**No se implementará** la búsqueda facial automatizada (recorte de rostro y envío a PimEyes,
FaceCheck.ID, Lenso o Search4Faces), ni la puntuación de identidad que combina cara, correo,
teléfono y ubicación para identificar a una persona a partir de su foto. Es una capacidad
de identificación y localización de personas que no depende de la autorización del objetivo.
Los enlaces manuales que ya existen en `media.reverse` se mantienen.

## 9. Plan priorizado

| Fase | Contenido | Listo cuando |
|---|---|---|
| 0 | Esta auditoría · `git init` | Documento entregado; repositorio con un commit base |
| 1 | Arreglos: `web.wayback`, jitter en reintentos, estado `skipped` visible para módulos sin clave, avisos de ruff, `pyproject` con ruff, mypy y extras dev | `ruff` y `pytest` en verde; `wayback` termina dentro de su presupuesto |
| 2 | Contrato de datos: Pydantic `Entity`/`Finding`/`Edge` versionado, con `source_url` y `retrieved_at` obligatorios; adaptar los 42 módulos | Todos los módulos emiten el esquema; test que rechaza un hallazgo sin fuente |
| 3 | Informe HTML único y autocontenido: JSON embebido, JS/CSS inline, grafo y tablas sin CDN, miniaturas en data URI ≤1200 px, sin peticiones de red al abrirlo | Test que verifica cero URLs remotas en `src`/`@import`; se abre sin conexión |
| 4 | Imagen: pHash, aviso de metadatos borrados, ELA, coherencia de la posición solar con la hora EXIF, OCR (si existe tesseract) | Tests con fixtures |
| 5 | Email/usuario: ampliar el catálogo de `registros.json`, catálogo WhatsMyName, verificación por contenido de la página | Tests con fixtures HTML; sin falsos positivos en un alias inexistente |
| 6 | Dominio/IP: crt.sh dedicado, Wayback robusto, CNAME/NS completos | Tests con fixtures |
| 7 | Reglas de pivote declarativas en YAML, con límite de profundidad y coste | Test del motor con reglas de ejemplo |
| — | API, cola, workers, OTel, S3 | **Decisión pendiente** (§7): propuesta mantener la CLI |
