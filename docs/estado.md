# Estado y plan — osint-term

Fecha: 2026-12-15. **Fase 0 cerrada (PR #1, squash `dbf485e`). Fase 1 en curso en `fase-1-motor-automatico` (PR #2, borrador).**

## Lo que he entendido

- Repositorio **ya es git** (29 commits, remoto en GitHub, rama `main`): `git init` de la fase 0 no aplica.
- Pipeline: `cli.detect()` → `Entity` (dataclass) → `Runner` por niveles (semáforo, alcance por
  dominio base, `HARVEST_FROM`, `COHOSTED`, regex `DEGRADED`) → `Result` → `Reporter` (jsonl/json/
  csv/md/html) → `report/informe.py` (esquema `osint-informe/1`, JSON embebido, sin red).
- Contrato de módulo: `@module(name, category, targets, ...)` + handler async → `list[Result]`.
- Procedencia ya implementada (`default_source`, `coverage[].sin_fuente`), informe autocontenido y
  determinista, módulo de caras (`face.py`, `face_pivot.py`, `face_pimeyes.py`) con consenso.
- Medido hoy: **249 tests en verde, 2 saltados, 1 excluido (`network`); cobertura de `osint/` = 51 %** (no el 36 % de la
  auditoría: el código de caras y el informe han subido el número). `tui.py` 0 %, `cli.py` 40 %.
  Esa cifra es el suelo de la regla 4 («global nunca por debajo de la actual»).
- 42 módulos registrados; las 10 claves vacías hacen que sus módulos queden `skipped`.

## Decisiones confirmadas (2026-12-15)

1. **Fase 5 íntegra** (FaceCheck.ID, Lenso, Search4Faces, consenso, puntuación 0-100 con desglose,
   `--face` en el runner). Se deroga `docs/auditoria.md` §8: el ADR 0003 «Revisión de alcance:
   reconocimiento facial y puntuación de identidad» y la marca de §8 como superada van **en el
   mismo commit, al abrir la fase 5**, no antes. Se mantiene el pivote por nombre solo para figuras
   públicas verificables. PimEyes: fixtures grabados y `@pytest.mark.network`; hoy **no existe
   ninguna captura real** (ver tests saltados), así que la fase 5 empieza por grabarla.
2. **`web.wayback`:** sin `collapse` (ADR 0001); presupuesto derivado de `module_timeout`; TODO en el
   módulo y test `@pytest.mark.network` que mide la latencia con y sin `collapse=urlkey`. Si en tres
   ejecuciones seguidas el CDX responde en < 15 s, ADR 0004 y cambio. No bloquea.
3. **Auto:** solo con TTY y confirmación; sin TTY, `passive`. `--yes` fuerza `auto` sin preguntar;
   `--yes` sin TTY es error si no se pasó `--active` o `-p`.
4. **`detect`:** 30 casos como tabla parametrizada `(entrada, tipo, confianza, motivo)`; `--type`
   gana siempre. Reglas explícitas y con test propio:
   - hex de 40 con prefijo `0x` → crypto, nunca hash;
   - hex de 32/40/64 sin prefijo → hash, confianza 50, motivo «alfabeto hex»;
   - un token sin punto, espacio ni `@` → username, no dominio;
   - con espacio y 2+ tokens alfabéticos → person;
   - una ruta que existe en disco gana a todo; la extensión sola no basta (si no existe, error);
   - confianza y motivo obligatorios en todo retorno, también en error.
5. **Sin `git init`.** Fase 0 conserva CI, lockfile, Docker y pre-commit.
6. **Cobertura (regla 4):** suelo global 51 % medido, ≥ 85 % en código nuevo, nunca baja.
7. **ADR conjunto** (0002 está ocupado por PimEyes; será el siguiente libre) para `pydantic`,
   `python-dotenv` y `pip-tools`, con la justificación de cada una.
8. **Ritmo:** fase a fase con tu confirmación al cerrar cada una; dentro de una fase decido lo
   reversible y lo anoto aquí.

## Tests saltados (2) y excluidos (1)

El excluido por `-m 'not network'` es `tests/test_wayback.py::test_wayback_latencia_collapse` (mide el CDX real de Wayback; decisión 2).

Los dos son de `tests/test_face_pimeyes.py`: `test_parse_pimeyes_extrae_caras` y
`test_parse_pimeyes_sin_sesion_marca_bloqueado`. Se saltan con `skipif` porque falta
`fixtures/raw_pimeyes.html`: la captura real exige resolver a mano el reto de Cloudflare y entrar
con `--pimeyes-login`, y no se ha hecho. Mientras tanto el parser de PimEyes no está verificado
contra el sitio real (los demás tests de PimEyes usan HTML sintético).

## Notas de diseño de la fase 0 (reversibles, decididas)

- `detect` vive en `core/detect.py` y devuelve `Detection(entity, confianza, motivo)`; en error
  devuelve `entity=None`, confianza 0 y el motivo (la CLI lo convierte en `ValueError` como hoy).
- `meta["puerto"]` para `host:puerto` y `[v6]:puerto`; `meta["host_original"]` en dominios.
- `username.enumerate` se rebaja a confianza 40 con `debil: true` cuando no hay `present`/`absent`
  ni contenido verificado.

## Plan de la fase 0 (rama `fase-0-higiene`)

| Unidad (un commit cada una) | Verificación |
|---|---|
| `core/detect.py` con `(Entity, confianza, motivo)` y sus casos; `cli.detect` delega | tests de los casos; confianza < 60 pide confirmación con TTY |
| `Entity.normalize` conserva `www.` y guarda `meta["host_original"]` | test; revisar `in_scope`/dedupe que dependían de quitarlo |
| `E.CERT` y `E.SOCIAL`: decisión en ADR (propongo activar `social`, eliminar `cert` si ningún módulo lo usa) | grep de usos |
| `web.wayback`: presupuesto desde `module_timeout` | test con cliente falso lento |
| `username.enumerate`: sin `present`/`absent` o contenido verificado → confianza 40 y `debil: true` | test de un `200` genérico |
| `--keep N` y purga de `out/` | test con directorios temporales |
| CI (matriz 3.11-3.13), lockfile, `Dockerfile` multi-stage no-root, `.env.example`, `pre-commit` | `ruff`, `mypy`, `pytest` locales; CI no se puede ejecutar aquí |

Aceptación: casos de `detect` en verde; un `200` genérico ya no cuenta como cuenta; los tres
comandos de verificación en verde; cobertura global ≥ 51 %.

## Fases 1-12

Sin cambios respecto al encargo, salvo lo dicho arriba (fase 5). Las detallaré en este fichero al
cerrar la anterior.

## Fase 0 — registro de lo hecho y de lo decidido dentro de la fase

Correcciones del visto bueno aplicadas:
1. **`www.`**: tests antes del cambio (`tests/test_www.py`, 4 en rojo antes). `Entity.value` y
   `meta["host_original"]` conservan `www.`; `Entity.key` usa el host sin `www.`; `base_domain` e
   `in_scope` normalizan; `default_source` usa el host original. DEMO: la prueba de determinismo
   (dos generaciones, bytes idénticos) sigue en verde. `test_normalize` de `test_smoke.py` cambió a
   propósito (contrato nuevo, no una relajación).
2. **`CERT`/`SOCIAL`**: `SOCIAL` activo; `CERT` se queda fuera de `TYPE_NAMES` con caducidad al
   cierre de la fase 7 (ADR 0005).
3. **PimEyes**: `reason` de los 2 `skip` apunta a la tarea de captura; `media.faces` lleva
   `experimental=True` (campo opcional nuevo en `@module`, por defecto `False`; el contrato no
   cambia), el catálogo lo marca y el informe y los hallazgos avisan. Un test falla cuando aparezca
   `fixtures/raw_pimeyes.html` para obligar a quitar la marca tras verificar el parser.

Decisiones reversibles tomadas:
- Numeración de ADR: 0003 y 0004 quedan reservados (alcance facial y `collapse`); esta fase usa
  0005 (tipos) y 0006 (dependencias).
- `username.enumerate`: «verificado» = el sitio declara `present`/`absent` o la respuesta es JSON
  que nombra al usuario. Si no, confianza 40, `debil: true`, severidad `info`, **con `source`**.
- `detect`: solo los **archivos** existentes ganan a todo; un directorio con nombre de dominio no
  reclama el valor. Un archivo existente de tipo no soportado no reclama el valor.
- `ASabc` es error por la regla `AS` en mayúsculas + minúsculas; `Ashley` sigue siendo username.
- `pytest`: `-rs` por defecto (saltados con motivo) y `-m 'not network'`; marcador `network`
  registrado.
- Lockfiles regenerados con `pip-compile --python 3.11` (ADR 0006) tras comprobar que el generado con 3.14 no era el suelo de la matriz. `lock-dev` incluye ahora los extras `pdf` y `face-browser`: sin ellos faltaba `playwright` y fallaban 3 tests y 4 comprobaciones de `mypy` fuera del venv local.
- `Handler` en `core/registry.py` pasa de `Awaitable` a `Coroutine` (el contrato sigue siendo un handler `async`); `asyncio.run` lo exige y `mypy` lo detectaba en 3.11-3.13.

## Fase 0 — correcciones de `detect` tras la revisión (reversibles, decididas)

- `-t image` / `-t doc` validan que el archivo exista; si no, error «el archivo no existe».
- `mailto:` se limpia al principio (también `?subject=…`); si el correo no valida, «correo no válido tras mailto:».
- Host + ruta con espacios es URL antes que persona. `example.com ruta` (sin `/`) se interpreta como
  `https://example.com/ruta` con confianza 55 (< 60: pide confirmación con TTY). Decisión mía; si
  prefieres que sea error, se cambia en una línea.
- Resultado local: 261 pasan, 2 saltados, 1 excluido; `ruff` y `mypy` en verde.

## Incidencias conocidas

- **`act` falla en «Set up job»** (2026-12-15): el runner no tiene la imagen `catthehacker/ubuntu:act-latest`
  y con `--pull=false` no la descarga. Es del runner, no del código. Solución: `act --pull -j verificacion
  -P ubuntu-latest=catthehacker/ubuntu:act-latest` (descarga ~1 GB la primera vez). Decisión: la CI real del
  PR es la fuente de verdad; `act` solo aproxima.

## Fase 1 — motor automático (en curso)

Hecho y con CI verde (3.11/3.12/3.13):
- `osint/data/pivotes.yaml` (40 reglas) y `osint/core/pivotes.py`: carga validada (tipos, acciones, sin
  comodín en `cosechar`, regla activa con coste > 0, duplicados rechazados) y `cargar_seguro()` que nunca
  lanza: un YAML roto deja el motor sin reglas y con un aviso.
- **Regla de confianza:** se expande si `resultado >= max(confianza_minima de la regla, umbral)`. La
  fórmula `min(resultado, regla) >= umbral` es equivalente a «resultado ≥ umbral y regla ≥ umbral» y una
  regla de 70 no exigía nada; la regla puede endurecer el umbral global para su par, nunca aflojarlo.
  `grafo` no se filtra por confianza (COHOSTED sigue en el grafo con confianza 0).
- `email.validate`: alias del correo con confianza 65 y procedencia `derived` (`finding:<id>`); roles de
  correo en `core.util.is_role_account` (ignora `+etiqueta`, mayúsculas y `no_reply`/`no-reply`).
- `media.exif → person` exige 70 y el módulo descarta marcas, modelos y software (lista y comparación con
  los propios Make/Model/Software del fichero) antes de emitir la persona.
- `username.github → domain` cuesta 3; `web.urlscan` `ip → domain` cuesta 1.
- Sin regla para `ip.ports` y `email.smtp`: no emiten entidades, el presupuesto de pivote no los frena.

Pendiente (en este orden): conectar el runner (decisión por regla, aviso `core.pivote` por par sin regla
y análisis, presupuesto por coste acumulado, tope de 25 entidades nuevas por nivel y umbral en config),
precedencia de claves entorno > `.env` > `keys.yaml`, perfil `auto` con confirmación en claro, `--yes`,
`auto` → `passive` para correos de `FREE_PROVIDERS` sin alcance.
- Riesgo anotado: con semilla alias no hay `roots` y un dominio descubierto se expande sin alcance; al
  conectar el runner se limita por coste y por el tope por nivel.
