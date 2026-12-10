"""Petición a la web del dominio probando https y luego http."""
from __future__ import annotations


async def homepage(http, host: str, path: str = "/") -> tuple[str, int, dict[str, str], str]:
    for scheme in ("https", "http"):
        url = f"{scheme}://{host}{path}"
        status, headers, body = await http.get(url, quiet=True, retries=1)
        if status:
            return url, status, headers, body
    return "", 0, {}, ""
