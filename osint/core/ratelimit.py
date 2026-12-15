"""Token bucket por host, con jitter para no parecer un escáner."""
from __future__ import annotations

import asyncio
import random
import time
from collections import defaultdict

# Límites conocidos de servicios gratuitos (peticiones por segundo).
HOST_RATES = {
    "ip-api.com": 0.7,            # 45/min
    "api.github.com": 1.0,
    "crt.sh": 0.5,
    "haveibeenpwned.com": 0.15,   # 10/min en el plan básico
    "api.hackertarget.com": 0.5,
    "api.xposedornot.com": 0.2,
    "rdap.org": 1.0,
    "rdap.db.ripe.net": 1.0,
    "rdap.arin.net": 1.0,
    "www.virustotal.com": 0.06,   # 4/min plan gratuito
    "api.shodan.io": 1.0,
    "urlscan.io": 0.5,
    "web.archive.org": 0.5,
    "lite.duckduckgo.com": 0.5,
    "api.abuseipdb.com": 0.5,
    "api.securitytrails.com": 0.5,
}


class Limiter:
    def __init__(self, rate: float = 3.0, burst: int = 6, jitter: float = 0.35) -> None:
        self.rate, self.burst, self.jitter = float(rate), burst, float(jitter)
        self._tokens: dict[str, float] = {}
        self._stamp: dict[str, float] = defaultdict(time.monotonic)
        self._locks: dict[str, asyncio.Lock] = defaultdict(asyncio.Lock)

    def _rate(self, host: str) -> float:
        return min(self.rate, HOST_RATES.get(host, self.rate))

    async def acquire(self, host: str) -> None:
        rate = self._rate(host)
        burst = self.burst if host not in HOST_RATES else 2
        async with self._locks[host]:
            self._tokens.setdefault(host, float(burst))
            while True:
                now = time.monotonic()
                self._tokens[host] = min(burst, self._tokens[host] + (now - self._stamp[host]) * rate)
                self._stamp[host] = now
                if self._tokens[host] >= 1:
                    self._tokens[host] -= 1
                    break
                await asyncio.sleep((1 - self._tokens[host]) / rate)
        if self.jitter:
            await asyncio.sleep(random.uniform(0, self.jitter))
