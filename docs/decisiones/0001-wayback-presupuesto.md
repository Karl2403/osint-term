# 0001 — Presupuesto de tiempo de web.wayback

**Contexto.** El módulo superaba siempre el `module_timeout` de 150 s: 4 intentos de 60 s.
El encargo pedía 2 reintentos, esperas de 2 s y 6 s y 20 s por intento.

**Medición (2026-12-10).** La API CDX tardó 7,6 s, 30,5 s y 35,7 s en responder consultas
equivalentes, y la forma con comodín (`url=*.dominio/*&collapse=urlkey`) no respondió en 40 s.
Con 20 s por intento el módulo fallaría casi siempre.

**Decisión.**
- Consulta `matchType=domain` sin `collapse` y con `limit=1500`.
- 40 s por intento, 1 reintento con 2 s de espera: 82 s como máximo.
- Presupuesto del módulo de 90 s con `asyncio.wait_for`. Si se agota, se emite un error
  legible en vez de quedarse colgado.
