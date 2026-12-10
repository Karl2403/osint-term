from __future__ import annotations

from ...core.models import E, Entity, Result, Sev, result
from ...core.registry import module

M = "hash.lookup"
ALGO = {32: "md5", 40: "sha1", 64: "sha256"}


@module("lookup", "hash", (E.HASH,), "Hash conocido: CIRCL hashlookup (NSRL) y enlaces a malware")
async def run(ent: Entity, http, cfg) -> list[Result]:
    algo = ALGO.get(len(ent.value), "sha256")
    status, data = await http.json_status("GET", f"https://hashlookup.circl.lu/lookup/{algo}/{ent.value}")
    out: list[Result] = []
    if status == 200 and isinstance(data, dict):
        out.append(result(M, "hash", ent, f"Fichero conocido (NSRL/CIRCL): {data.get('FileName') or '?'}",
                          kind="finding", severity=Sev.INFO, confidence=90,
                          data={k: data.get(k) for k in ("FileName", "FileSize", "ProductCode",
                                                         "source", "hashlookup:trust", "SHA-256")},
                          note="El hash figura en bases de software legítimo conocido."))
    elif status == 404:
        out.append(result(M, "hash", ent, "Hash desconocido en CIRCL hashlookup",
                          note="No es un fichero de software estándar conocido."))
    for name, url in {"VirusTotal": f"https://www.virustotal.com/gui/file/{ent.value}",
                      "MalwareBazaar": f"https://bazaar.abuse.ch/browse.php?search={algo}%3A{ent.value}",
                      "Hybrid Analysis": f"https://www.hybrid-analysis.com/search?query={ent.value}"}.items():
        out.append(result(M, "hash", ent, f"Consultar en {name}", source=url, confidence=50))
    return out
