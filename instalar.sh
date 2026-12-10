#!/usr/bin/env bash
# instalar.sh — instala osint-term en un entorno virtual SIN tocar el código fuente.
set -euo pipefail
cd "$(dirname "$0")"

say() { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }

say "Comprobando Python"
python3 -c 'import sys; assert sys.version_info >= (3, 11), "Se necesita Python 3.11+"; print(sys.version)'

say "Creando entorno virtual"
[ -d .venv ] || python3 -m venv .venv
# shellcheck disable=SC1091
source .venv/bin/activate
python -m pip install -q --upgrade pip
python -m pip install -q -e ".[dev]"

[ -f config.yaml ] || cp config.example.yaml config.yaml
if [ ! -f keys.yaml ]; then
  printf '%s: ""\n' shodan virustotal censys_id censys_secret hibp github urlscan abuseipdb securitytrails intelx > keys.yaml
fi
chmod 600 keys.yaml

say "Pruebas"
python -m pytest -q tests

say "Listo"
cat <<'INFO'

  source .venv/bin/activate
  osint                  # interfaz guiada
  osint --list           # catálogo de módulos

Opcional: sudo apt install libimage-exiftool-perl   (EXIF más completo)
          sudo apt install tor                       (perfil sigiloso)
INFO
