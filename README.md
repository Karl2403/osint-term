<div align="center">

# 🔎 osint-term

**Framework OSINT de terminal con interfaz guiada en español.**
Pasivo por defecto · funciona sin claves · informes autocontenidos con procedencia por hallazgo.

[![CI](https://github.com/Karl2403/osint-term/actions/workflows/ci.yml/badge.svg)](https://github.com/Karl2403/osint-term/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11%20|%203.12%20|%203.13-blue)
![Módulos](https://img.shields.io/badge/módulos-44-informational)

[Instalación](#instalación) · [Uso](#uso) · [Objetivos](#objetivos-admitidos) · [Perfiles](#perfiles) · [Módulos](#módulos-44) · [Informes](#informes) · [Docker](#docker)

</div>

> Práctica de ciberseguridad: úsalo solo contra objetivos propios, públicos o con autorización expresa.

## Instalación

    bash instalar.sh
    source .venv/bin/activate

Opcional: `sudo apt install libimage-exiftool-perl` (EXIF más completo) y `tor` (perfil sigiloso).

## Uso

    osint                              # interfaz guiada (menús)
    osint ejemplo.com                  # análisis directo, perfil equilibrado
    osint -p quick ana@ejemplo.com     # rápido
    osint -p full 203.0.113.10         # ACTIVO: puertos, AXFR, SMTP, rutas sensibles
    osint -t company "Acme SL"         # forzar tipo de objetivo
    osint -c dns,web ejemplo.com       # solo ciertas categorías
    osint -m dns.records,web.tls x.com # solo ciertos módulos
    osint --menu ejemplo.com           # elegir módulos a mano
    osint foto.jpg                     # metadatos, GPS, hashes
    osint --list                       # catálogo de módulos
    osint --keys                       # estado de las APIs opcionales

Más opciones: `osint -h` (`--graph`, `--ports 1-1024`, `--tor`, `--proxy`, `--no-cache`,
`-q`, `--max-entities`…). Ctrl+C detiene el análisis y **guarda** lo obtenido.

## Objetivos admitidos

dominio · IP (v4/v6) · correo · usuario/alias · persona · teléfono · empresa · URL ·
hash · ASN · cartera BTC/ETH · imagen local · documento PDF/Office/ODF.

## Perfiles

| Perfil | Profundidad | Modo | Uso |
|---|---|---|---|
| quick | 1 | pasivo | vistazo rápido |
| passive (defecto) | 2 | pasivo | equilibrado |
| full | 2 | **activo** | toca el objetivo: solo con autorización |
| stealth | 1 | pasivo vía Tor | requiere Tor en 127.0.0.1:9050 |

El análisis es recursivo: lo que se descubre (IPs, subdominios, correos…) se investiga
en el siguiente nivel, pero solo si está **dentro del alcance** (mismo dominio base que
la semilla) y hasta `max_entities`, para no desbordarse con terceros (CDN, registradores…).

## Módulos (44)

- **dns**: records (SPF/DMARC/DKIM/CAA/DNSSEC/comodín), whois (RDAP), subdomains
  (crt.sh, certspotter, hackertarget, anubis + resolución), takeover, axfr*, securitytrails†
- **ip / asn**: geo, internetdb (Shodan sin clave), rdap, ports*, shodan†, abuseipdb†, censys†, asn.ripe
- **web**: headers, tls, files (robots/sitemap/security.txt), exposed* (.git, .env, backups),
  wayback, urlscan, dorks
- **email**: validate, xposedornot, gravatar, holehe, breaches† (HIBP), smtp*
- **username**: enumerate (26 sitios calibrados), github
- **person**: public (Wikipedia, Wikidata, OpenAlex, ORCID, GitHub por nombre)
- **media.faces**: detecta caras, busca el rostro (Yandex, TinEye; Bing/Lens con clave; PimEyes con navegador y `--pimeyes-login`: coincidencias gratis, dominios y URLs de origen solo con desbloqueo de pago) y pivota por nombre solo si es figura pública verificable (filtro en `face_pivot.is_known_person`); requiere `pip install -e .[face]` (PimEyes: además `.[face-browser]`)
- **person / company / phone**: search, registry, info
- **crypto / hash / url / intel**: address, lookup, analyze, virustotal†
- **leak**: dorks, github†, intelx†
- **media**: exif (GPS), docmeta, reverse

`*` activo (solo con `-p full` o `--active`) · `†` requiere clave en `keys.yaml`.

## Informes

Cada análisis crea además un informe visual autocontenido (`<tipo>-<objetivo>-<fecha>.html`) y crea `out/<objetivo>-<fecha>/` con `report.html` (filtrable), `report.md`,
`report.json`, `report.csv`, `results.jsonl` y, opcionalmente, el grafo
(`dot`, `graphml`, `json`, `mermaid`, `neo4j`).

Para regenerar el informe HTML autocontenido de un job (`id` = nombre del directorio en `out/`):

    python -m osint.report build --job <id>     # forma canónica
    python -m osint.report build --job DEMO     # fixture completo, sin APIs

Tras `pip install -e .` queda también el atajo `report:build`, equivalente a lo anterior:

    report:build --job <id>

## Claves de API

Todo funciona sin claves. Rellena `keys.yaml` (o variables de entorno como
`SHODAN_API_KEY`, `VT_API_KEY`, `HIBP_API_KEY`, `GITHUB_TOKEN`…) para activar los módulos `†`.

## Pruebas

    ruff check . && mypy osint && python -m pytest -q

Los tests no usan red: los fixtures van en `fixtures/` y se inyectan por un cliente HTTP falso.
Los saltados se listan con su motivo (`-rs`); los que necesitan red real llevan
`@pytest.mark.network` y se excluyen por defecto (`pytest -m network`).

## Docker

    docker build -t osint-term .
    docker run --rm osint-term --version
    docker run --rm -v "$PWD/out:/home/osint/out" osint-term ejemplo.com

Imagen multi-stage, usuario no-root (uid 10001) y dependencias fijadas desde `requirements/lock.txt`.

## Opciones de entrada

- `--type <tipo>` fija el tipo y gana siempre a la detección automática. La detección devuelve
  confianza y motivo; con confianza < 60 pide confirmación si hay TTY y, sin TTY, decide y lo avisa.
- `--phone-region ES` para teléfonos sin prefijo internacional.
- `--keep N` conserva solo los N jobs más recientes de `out/`.
- Dependencias fijadas en `requirements/lock*.txt`; claves de ejemplo en `.env.example`.
