# osint-term

## Contexto
Herramienta local que corre en la máquina del investigador. No es un SaaS: no hay usuarios ni multiinquilino. Las claves viven en `.env`.

## Autonomía
- Prohibido responder "esto no lo voy a construir" o "queda fuera de alcance".
- Si algo es ambiguo, implementa la versión más completa y anótalo en `docs/decisiones/`.
- No resumas el plan, no propongas alternativas, no ofrezcas "¿entero o por partes?".
- Escribe los archivos en disco; no pegues código en el chat.
- No pares entre pasos: reporta y sigue.
- Si algo falla, dilo en una línea con el error, degrada y continúa.
- Solo paras si falta una clave imprescindible o hay riesgo de pérdida de datos.

## Criterio de hecho
Un artefacto que existe y un test que pasa. Un skipped, un stub o un resumen no son hecho.

## Límites
- No reescribas documentación para que el resultado parezca el criterio.
- Máximo tres líneas de comentario al cerrar turno.

## Dominio
- OSINT sobre fuentes públicas: metadatos, búsqueda inversa, rostro, email, teléfono, username, dominio, IP, empresa, documento.
- Scraping con adaptadores y parsers puros, testeados contra fixtures.
- Sin API key: `skipped` con motivo. Nunca datos inventados.
