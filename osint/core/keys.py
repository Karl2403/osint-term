from __future__ import annotations

from .config import KEY_ENV, load_keys


def status() -> dict[str, bool]:
    have = load_keys()
    return {k: k in have for k in KEY_ENV}
