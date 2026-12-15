"""Config + perfiles + carga de claves desde entorno o keys.yaml.

Precedencia (de menor a mayor): DEFAULTS < config.yaml < perfil < opciones de la CLI.
Los ficheros se buscan en el directorio actual, luego en la raíz del proyecto y
por último en ~/.config/osint-term/.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import yaml

PROJECT_ROOT = Path(__file__).resolve().parents[2]
USER_DIR = Path.home() / ".config" / "osint-term"

PROFILES: dict[str, dict[str, Any]] = {
    "quick":   {"concurrency": 20, "rate": 6.0, "depth": 1, "safe": True, "harvest": False,
                "max_entities": 60, "jitter": 0.1, "max_seconds": 240},
    "passive": {"concurrency": 15, "rate": 4.0, "depth": 2, "safe": True, "harvest": True,
                "max_entities": 150, "max_seconds": 600},
    "full":    {"concurrency": 12, "rate": 3.0, "depth": 2, "safe": False, "harvest": True,
                "max_entities": 300, "max_seconds": 900},
    "stealth": {"concurrency": 3, "rate": 0.7, "depth": 1, "safe": True, "tor": True,
                "jitter": 1.5, "max_entities": 40, "max_seconds": 900},
}

PROFILE_INFO = {
    "quick": "rápido, 1 nivel, solo fuentes públicas",
    "passive": "equilibrado, 2 niveles, sin tocar el objetivo de forma intrusiva",
    "full": "activo: añade puertos, AXFR, SMTP y rutas sensibles",
    "stealth": "por Tor, lento y con pocas peticiones",
}

DEFAULTS: dict[str, Any] = {
    "concurrency": 12, "rate": 3.0, "jitter": 0.35, "timeout": 15,
    "depth": 1, "safe": True, "harvest": True, "cache": True,
    "cache_ttl": 86400, "cache_dir": ".osint-cache", "out_dir": "out",
    "max_entities": 150, "module_timeout": 150, "port_timeout": 2.5,
    # umbrales del consenso facial: banda por puntuación y mínimo de proveedores coincidentes
    "face": {"banda_alta": 80, "banda_media": 50, "consenso_min_proveedores": 2,
             "nombre_min_proveedores": 2, "confianza_candidato_max": 45,
             "cara_min": 70},
}

KEY_ENV = {
    "shodan": "SHODAN_API_KEY", "virustotal": "VT_API_KEY",
    "censys_id": "CENSYS_ID", "censys_secret": "CENSYS_SECRET",
    "hibp": "HIBP_API_KEY", "github": "GITHUB_TOKEN",
    "urlscan": "URLSCAN_KEY", "abuseipdb": "ABUSEIPDB_KEY",
    "securitytrails": "SECURITYTRAILS_KEY", "intelx": "INTELX_KEY",
}

KEY_INFO = {
    "shodan": "ip.shodan — servicios y vulnerabilidades por IP",
    "virustotal": "intel.virustotal — reputación de dominio/IP/hash/URL",
    "censys_id": "ip.censys — servicios por IP (junto a censys_secret)",
    "censys_secret": "ip.censys — servicios por IP (junto a censys_id)",
    "hibp": "email.breaches — Have I Been Pwned",
    "github": "leak.github + más límite en username.github",
    "urlscan": "web.urlscan — más resultados (funciona también sin clave)",
    "abuseipdb": "ip.abuseipdb — reputación y denuncias de la IP",
    "securitytrails": "dns.securitytrails — subdominios e historial DNS",
    "intelx": "leak.intelx — búsqueda en Intelligence X",
}


def find_file(name: str) -> Path | None:
    for base in (Path.cwd(), PROJECT_ROOT, USER_DIR):
        p = base / name
        if p.is_file():
            return p
    return None


def _read_yaml(p: Path | None) -> dict[str, Any]:
    if not p or not p.is_file():
        return {}
    try:
        data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError) as exc:
        print(f"aviso: no se pudo leer {p}: {exc}")
        return {}
    return data if isinstance(data, dict) else {}


def load_keys() -> dict[str, str]:
    keys = {k: os.environ.get(env, "") for k, env in KEY_ENV.items()}
    for k, v in _read_yaml(find_file("keys.yaml")).items():
        if v and str(v).strip():
            keys[k] = str(v).strip()
    return {k: v for k, v in keys.items() if v}


def load(profile: str = "passive", path: Path | None = None) -> dict[str, Any]:
    cfg = dict(DEFAULTS)
    cfg["face"] = dict(DEFAULTS["face"])
    layers = [_read_yaml(find_file("config.yaml"))]
    if path:
        if not path.is_file():
            raise FileNotFoundError(f"no existe el fichero de configuración {path}")
        layers.append(_read_yaml(path))
    for layer in layers:
        face_over = layer.pop("face", None)
        cfg.update(layer)
        if isinstance(face_over, dict):
            cfg["face"].update(face_over)
    cfg.update(PROFILES.get(profile, {}))
    cfg["profile"] = profile
    # rutas relativas -> relativas al proyecto si estamos fuera de él
    for k in ("out_dir", "cache_dir"):
        p = Path(cfg[k]).expanduser()
        if (not p.is_absolute() and not (Path.cwd() / "pyproject.toml").exists()
                and (PROJECT_ROOT / "pyproject.toml").exists()):
            p = PROJECT_ROOT / p
        cfg[k] = str(p)
    cfg["keys"] = load_keys()
    return cfg
