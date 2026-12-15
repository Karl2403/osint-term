# 0006 — Dependencias nuevas: pydantic, python-dotenv, pip-tools

**Contexto.** La regla 7 del encargo prohíbe dependencias nuevas salvo que la fase las nombre.
Las fases 0-2 nombran tres. Este ADR las justifica juntas (2026-12-15). Solo `pip-tools` entra
ahora; las otras dos entran en la fase que las usa.

| Paquete | Fase | Tipo | Justificación | Alternativa descartada |
|---|---|---|---|---|
| `pip-tools` | 0 | solo `dev` | `pip-compile` genera `requirements/lock.txt` (runtime) y `lock-dev.txt` con versiones y dependencias transitivas fijadas; CI y Docker instalan de ahí. No se distribuye. | `uv`/`poetry`: cambian el flujo de empaquetado y no estaban pedidos |
| `python-dotenv` | 1 | runtime | Cargar `.env` en el arranque para que los módulos con clave presente se activen solos. Hoy solo `face.env_key` lee `.env` a mano; el resto exige variables exportadas. Pequeña, sin dependencias propias. | Parser propio: duplica casos límite (comillas, `export`, comentarios) |
| `pydantic>=2` | 2 | runtime | Validación en la frontera del contrato de datos: `Finding` rechaza un hallazgo sin `source_url`/`retrieved_at` y un `source_kind` incoherente, y el esquema lleva `schema_version`. Las dataclasses no validan. | `dataclasses` + validadores a mano: más código y sin esquema JSON exportable |

**Consecuencias.**
- Los lockfiles se han generado con Python 3.14 (el único intérprete disponible donde se escribió);
  la matriz de CI 3.11-3.13 instala desde ellos y fallará si algún pin exige 3.14. Si ocurre, se
  regenera con 3.11 como intérprete de referencia.
- `pip-audit` sigue en `dev`; correr `pip-audit -r requirements/lock.txt` al regenerar.
- Regenerar: `pip-compile --strip-extras -o requirements/lock.txt pyproject.toml` y
  `pip-compile --strip-extras --extra dev --extra face --extra email -o requirements/lock-dev.txt pyproject.toml`.
