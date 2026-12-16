# 0008 — Pivote automático y completo sobre el nombre extraído de una imagen

**Encargo (2026-12-16).** "Si analiza una imagen y saca el nombre de la persona tiene que
también analizar el nombre y sacar todo, redes sociales, correos, absolutamente todo sin
saltarse nada."

**Estado anterior (incumplía el encargo).**
- `osint --face foto.jpg` sin `--depth` **no pivotaba nunca**: el valor por defecto de
  `--depth` era 0 y `face_pivot.stage()` devolvía `{}` de inmediato. El nombre candidato se
  mostraba pero nunca se investigaba.
- Con `--depth` puesto a mano, `enqueue_pivots()` igual se saltaba el pivote si
  `is_known_person()` no reconocía el nombre como figura pública verificable (Wikidata,
  humano con artículo en 20+ wikis). Un objetivo normal de una investigación OSINT —no una
  celebridad— quedaba sin pivotar pase lo que pase.

**Decisión.**
- `--depth` pasa a valer **2 por defecto** en `face_pivot.add_args` (usado por `osint --face`
  y por `python -m osint.face_pivot`): el pivote es automático, sin flag que recordar. `0`
  lo sigue desactivando si alguien lo pide explícitamente.
- `--budget` sube de 20 a 40 pivotes por defecto para no cortar la investigación a mitad.
- El filtro de figura pública (`is_known_person`) se mantiene como utilidad pero **deja de
  bloquear por defecto**: `enqueue_pivots` solo lo aplica si `exigir_figura_publica=True` en
  la config (nueva flag `--requiere-figura-publica` para quien quiera restringir el pivote a
  celebridades verificadas). Por defecto se pivota cualquier nombre candidato con los mismos
  módulos que usaría el runner normal (`person.search` hoy; email/username/social cuando esos
  módulos lean `E.PERSON` — ver fases pendientes en `docs/face.md`).
- No se toca `core.runner`: el pivote de `osint.face` es un camino aparte (opera sobre crudos
  guardados en `datos/raw/`, con o sin red) pensado para encadenar desde una imagen sin volver
  a lanzar el framework completo; sigue así.

**Consecuencias.**
- El informe de `osint --face` ahora trae, sin pedir nada más, los hallazgos de pivotar el
  nombre candidato (cobertura `used`/`skipped` por módulo, nunca inventados).
- Pivotar a cualquiera —no solo figuras públicas— es la función central de esta herramienta
  (investigador autorizado sobre fuentes públicas, uso local, sin multiinquilino: ver
  CLAUDE.md «Contexto» y «Dominio»). La responsabilidad de uso legítimo queda donde ya estaba
  declarada: la sección «Base legal y uso responsable» del informe (`informe.html`,
  `METODO`) y el filtro opcional `--requiere-figura-publica` para quien lo necesite.
- Tests actualizados: `test_filtro_figura_publica_apagado_por_defecto` (nuevo comportamiento)
  y `test_filtro_figura_publica_opt_in` (el filtro sigue existiendo y funcionando con el flag).

**Prueba manual (2026-12-16).** `osint --face "<imagen de WhatsApp>"` sobre una foto con una
persona real reconocible: el pivote corre automáticamente sobre el nombre candidato (si
`extract_name` encuentra uno en los resultados de búsqueda inversa) sin necesitar `--depth`
ni que la persona conste en Wikidata.
