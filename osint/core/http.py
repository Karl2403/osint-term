"""Cliente HTTP endurecido: UA rotativo, proxy/Tor, reintentos, caché."""
from __future__ import annotations

import asyncio
import hashlib
import json
import random
import socket
import time
from pathlib import Path
from typing import Any

import httpx

from .ratelimit import Limiter

UA = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
]

MAX_BODY = 4 * 1024 * 1024
TOR = "socks5://127.0.0.1:9050"


def _wait(attempt: int, backoff: tuple[float, ...] | None, base: float = 1.0) -> float:
    """Espera antes del reintento ``attempt`` (0 = primero): fija o exponencial con jitter."""
    if backoff:
        return backoff[min(attempt, len(backoff) - 1)]
    return base * 2 ** attempt + random.uniform(0, base)


class FetchError(Exception):
    """Fallo de red legible para el usuario."""


def preflight(cfg: dict[str, Any]) -> str | None:
    """Comprueba que el proxy/Tor está disponible. Devuelve un mensaje de error o None."""
    if cfg.get("tor"):
        try:
            socket.create_connection(("127.0.0.1", 9050), timeout=2).close()
        except OSError:
            return ("Tor no está escuchando en 127.0.0.1:9050. Instálalo y arráncalo "
                    "(sudo apt install tor && sudo service tor start) o usa otro perfil.")
    return None


class Http:
    def __init__(self, cfg: dict[str, Any], limiter: Limiter) -> None:
        self.cfg = cfg
        self.limiter = limiter
        self.use_cache = bool(cfg.get("cache", True))
        self.cache_dir = Path(cfg.get("cache_dir", ".osint-cache"))
        self.cache_ttl = int(cfg.get("cache_ttl", 86400))
        if self.use_cache:
            self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.proxy = TOR if cfg.get("tor") else (cfg.get("proxy") or None)
        self.client = httpx.AsyncClient(
            proxy=self.proxy,
            timeout=httpx.Timeout(float(cfg.get("timeout", 15)), connect=10.0),
            follow_redirects=True,
            verify=not cfg.get("insecure", False),
            limits=httpx.Limits(max_connections=int(cfg.get("concurrency", 12)) * 3),
        )
        self.requests = 0

    def _path(self, method: str, url: str, body: Any) -> Path:
        h = hashlib.sha256(f"{method}|{url}|{body}".encode()).hexdigest()[:32]
        return self.cache_dir / h[:2] / f"{h}.json"

    def _cache_get(self, p: Path) -> tuple[int, dict[str, str], str] | None:
        try:
            if p.exists() and (time.time() - p.stat().st_mtime) < self.cache_ttl:
                d = json.loads(p.read_text(encoding="utf-8"))
                return d["status"], d["headers"], d["text"]
        except (OSError, ValueError, KeyError):
            pass
        return None

    def _cache_put(self, p: Path, out: tuple[int, dict[str, str], str]) -> None:
        try:
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(json.dumps({"status": out[0], "headers": out[1], "text": out[2]}),
                         encoding="utf-8")
        except OSError:
            pass

    async def request(self, method: str, url: str, *, body: str | bytes | None = None,
                      json_body: Any = None, headers: dict[str, str] | None = None,
                      retries: int = 2, use_cache: bool = True, quiet: bool = False,
                      timeout: float | None = None, auth: tuple[str, str] | None = None,
                      backoff: tuple[float, ...] | None = None,
                      **_: Any) -> tuple[int, dict[str, str], str]:
        """Devuelve (status, cabeceras, texto).

        Reintenta solo errores transitorios (429, 502-504, fallos de red), con espera
        exponencial + jitter, o con las esperas fijas de ``backoff`` si se indican.
        Con quiet=True un fallo de red devuelve (0, {}, "") en lugar de lanzar FetchError.
        """
        cache_body = json.dumps(json_body, sort_keys=True) if json_body is not None else body
        caching = use_cache and self.use_cache and auth is None
        p = self._path(method, url, cache_body) if caching else None
        if p:
            hit = self._cache_get(p)
            if hit:
                return hit

        hdrs = {"User-Agent": random.choice(UA), "Accept": "*/*",
                "Accept-Language": "en-US,en;q=0.8"}
        if headers:
            hdrs.update(headers)

        try:
            host = httpx.URL(url).host or "?"
        except Exception as exc:  # noqa: BLE001
            if quiet:
                return 0, {}, ""
            raise FetchError(f"URL no válida: {url}") from exc

        last: Exception | None = None
        for attempt in range(retries + 1):
            await self.limiter.acquire(host)
            try:
                self.requests += 1
                kw: dict[str, Any] = {"headers": hdrs}
                if json_body is not None:
                    kw["json"] = json_body
                elif body:
                    kw["content"] = body
                if timeout:
                    kw["timeout"] = timeout
                if auth:
                    kw["auth"] = auth
                r = await self.client.request(method, url, **kw)
                if r.status_code == 429 and attempt < retries:
                    try:
                        wait = float(r.headers.get("Retry-After", ""))
                    except ValueError:
                        wait = _wait(attempt, backoff, base=3.0)
                    await asyncio.sleep(min(wait, 20))
                    continue
                if r.status_code in (502, 503, 504) and attempt < retries:
                    await asyncio.sleep(_wait(attempt, backoff))
                    continue
                text = r.text[:MAX_BODY] if r.content else ""
                out = (r.status_code, dict(r.headers), text)
                if p and r.status_code < 500 and r.status_code not in (202, 403, 429):
                    self._cache_put(p, out)
                return out
            except (httpx.HTTPError, OSError, UnicodeError) as exc:
                last = exc
                if isinstance(exc, (httpx.ConnectError, httpx.UnsupportedProtocol)) and attempt >= 1:
                    break
                if attempt < retries:
                    await asyncio.sleep(_wait(attempt, backoff))
        if quiet:
            return 0, {}, ""
        raise FetchError(f"{host}: {type(last).__name__} {last}".strip())

    async def get(self, url: str, **kw: Any) -> tuple[int, dict[str, str], str]:
        return await self.request("GET", url, **kw)

    async def post(self, url: str, **kw: Any) -> tuple[int, dict[str, str], str]:
        return await self.request("POST", url, **kw)

    async def get_json(self, url: str, **kw: Any) -> Any:
        """JSON o None si el servidor responde error o no es JSON. Lanza FetchError si no hay red."""
        headers = {"Accept": "application/json"}
        headers.update(kw.pop("headers", None) or {})
        status, _, text = await self.get(url, headers=headers, **kw)
        if status >= 400 or status == 0:
            return None
        try:
            return json.loads(text)
        except (ValueError, TypeError):
            return None

    async def json_status(self, method: str, url: str, **kw: Any) -> tuple[int, Any]:
        """(status, json|None). Útil para APIs con clave que devuelven 401/404 con sentido."""
        headers = {"Accept": "application/json"}
        headers.update(kw.pop("headers", None) or {})
        status, _, text = await self.request(method, url, headers=headers, **kw)
        try:
            return status, json.loads(text) if text else None
        except (ValueError, TypeError):
            return status, None

    async def close(self) -> None:
        await self.client.aclose()
