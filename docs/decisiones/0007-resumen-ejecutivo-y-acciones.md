# 0007 — Resumen ejecutivo arriba, acciones pendientes explícitas

**Encargo (2026-12-16, ambiguo).** "Que no se equivoque", "que pida más información si
necesita", "que todo sea automático", "que el informe/PDF saque primero lo importante
resumido y debajo lo desglosado". No se detalla qué contar como "importante" ni cómo "pedir
información" sin romper el modo no interactivo.

**Decisión — versión más completa, sin romper la automatización.**
- El informe ya abre con la sección `resumen` y detalla por secciones debajo; se amplía
  `resumen` en vez de rehacer la maqueta.
- `entity_highlights()` (`report/informe.py`) añade a `resumen` las entidades clave
  (persona, correo, teléfono, usuario, social, dominio, IP, empresa, cartera) con su conteo
  y hasta 6 valores por tipo, ordenadas por confianza máxima del hallazgo que las sustenta.
- `pending_actions()` sustituye el "pedir información" por una tabla explícita de claves de
  API ausentes (variable de entorno, qué activaría, qué módulos quedaron omitidos), derivada
  **literalmente** de los motivos ya registrados en Cobertura (`requiere clave: …` o un
  `FOO_API_KEY` citado en el motivo). Nunca inventa una clave que ningún módulo citó.
- No se añade ningún prompt bloqueante nuevo: `confirmar_semilla` ya decide sola sin TTY
  (0 cambios ahí). "Pedir más información" se resuelve dejando constancia visible de qué
  falta para ampliar la investigación, no deteniendo el job.
- "Que no se equivoque": no se tocó el motor de confianza/severidad (ya exige 2+ proveedores
  para "identidad probable", fuente+timestamp obligatorios, nunca datos inventados). El
  resumen ejecutivo reutiliza esas mismas reglas; no introduce una fuente nueva de verdad.

**Pruebas.** `tests/test_precision.py::test_resumen_entidades_clave` y
`::test_acciones_pendientes_derivan_de_cobertura`; suite completa (337 passed, 2 skipped por
fixture de PimEyes pendiente de captura, ya conocido).
