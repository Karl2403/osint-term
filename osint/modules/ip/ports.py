from __future__ import annotations

import asyncio

from ...core.models import E, Entity, Result, Sev, result
from ...core.registry import module

M = "ip.ports"
SERVICES = {21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 110: "pop3",
            111: "rpcbind", 135: "msrpc", 139: "netbios", 143: "imap", 161: "snmp", 389: "ldap",
            443: "https", 445: "smb", 465: "smtps", 587: "submission", 636: "ldaps", 873: "rsync",
            993: "imaps", 995: "pop3s", 1433: "mssql", 1521: "oracle", 2049: "nfs",
            2375: "docker", 3000: "http-dev", 3306: "mysql", 3389: "rdp", 5000: "http-dev",
            5432: "postgres", 5900: "vnc", 5984: "couchdb", 6379: "redis", 8000: "http-alt",
            8080: "http-proxy", 8443: "https-alt", 8888: "http-alt", 9000: "http-alt",
            9200: "elasticsearch", 11211: "memcached", 27017: "mongodb"}
TOP = sorted(SERVICES)
DANGER = {23: Sev.HIGH, 2375: Sev.CRIT, 6379: Sev.HIGH, 9200: Sev.HIGH, 11211: Sev.MED,
          27017: Sev.HIGH, 5984: Sev.MED, 5900: Sev.MED, 3389: Sev.MED, 445: Sev.MED,
          139: Sev.MED, 21: Sev.LOW, 3306: Sev.MED, 5432: Sev.MED, 1433: Sev.MED, 873: Sev.MED,
          2049: Sev.MED, 111: Sev.LOW, 161: Sev.LOW}
HTTP_PORTS = {80, 8000, 8080, 8888, 9000, 3000, 5000}


async def _probe(ip: str, port: int, timeout: float):
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
    except (OSError, asyncio.TimeoutError):
        return None
    banner = ""
    try:
        if port in HTTP_PORTS:
            writer.write(f"HEAD / HTTP/1.0\r\nHost: {ip}\r\n\r\n".encode())
            await writer.drain()
        banner = (await asyncio.wait_for(reader.read(256), 2.0)).decode("latin-1", "ignore").strip()
    except (OSError, asyncio.TimeoutError):
        pass
    finally:
        writer.close()
        try:
            await asyncio.wait_for(writer.wait_closed(), 1.0)
        except (OSError, asyncio.TimeoutError):
            pass
    return port, banner


def _ports(spec: str) -> list[int]:
    out: set[int] = set()
    for part in str(spec or "").split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            if a.isdigit() and b.isdigit():
                out.update(range(max(1, int(a)), min(65535, int(b)) + 1))
        elif part.isdigit() and 0 < int(part) < 65536:
            out.add(int(part))
    return sorted(out)[:2000]


@module("ports", "ip", (E.IP,), "Escaneo TCP connect (top-42 o --ports) + banner",
        passive=False, args={"ports": {"type": "str", "default": "", "help": "21,22,443 o 1-1024"}})
async def run(ent: Entity, http, cfg) -> list[Result]:
    ports = _ports(cfg.get("ports", "")) or TOP
    timeout = float(cfg.get("port_timeout", 2.5))
    sem = asyncio.Semaphore(100)

    async def guarded(p: int):
        async with sem:
            return await _probe(ent.value, p, timeout)

    found = [r for r in await asyncio.gather(*(guarded(p) for p in ports)) if r]
    out = []
    for port, banner in sorted(found):
        svc = SERVICES.get(port, "?")
        out.append(result(M, "ip", ent, f"TCP {port} abierto ({svc})", kind="finding",
                          severity=DANGER.get(port, Sev.INFO),
                          data={"port": port, "service": svc, "banner": banner[:200]},
                          confidence=95))
    out.append(result(M, "ip", ent, f"{len(found)} de {len(ports)} puertos abiertos",
                      data={"open": [p for p, _ in found]}))
    return out
