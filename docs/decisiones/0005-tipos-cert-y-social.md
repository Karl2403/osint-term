# 0005 — Tipos de entidad `CERT` y `SOCIAL`

**Contexto.** `E.CERT` y `E.SOCIAL` existían en el enum pero estaban excluidos de `TYPE_NAMES`
(no se podían forzar con `--type`) y ningún módulo los emite ni los consume.

**Decisión (2026-12-15).**
- `SOCIAL` se **activa**: entra en `TYPE_NAMES` y se puede forzar con `--type social`. Su
  consumidor llega en la fase 6 (perfiles de redes sociales); el informe ya lo agrupa en `usernames`.
- `CERT` **se mantiene** pero sigue **excluido** de `TYPE_NAMES`. Tiene uso previsto en la fase 7
  (certificados por SAN, huella, transparencia).

**Caducidad de `CERT`.** Si al cerrar la fase 7 ningún módulo emite `E.CERT`, se elimina del enum
en el mismo PR de cierre. No se mantienen tipos muertos indefinidamente.

**Consecuencias.** `osint --type social <valor>` funciona, pero hasta la fase 6 no hay módulos que
apliquen a ese tipo y el job queda con la cobertura vacía y sus motivos.
