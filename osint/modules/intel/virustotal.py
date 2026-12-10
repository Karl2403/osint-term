from __future__ import annotations

import base64

from ...core.models import E, Entity, Result, Sev, result
from ...core.registry import module

M = "intel.virustotal"


@module("virustotal", "intel", (E.DOMAIN, E.IP, E.HASH, E.URL),
        "Reputación en VirusTotal (motores que lo marcan como malicioso)",
        requires_keys=("virustotal",), max_depth=1)
async def run(ent: Entity, http, cfg) -> list[Result]:
    if ent.type is E.DOMAIN:
        path, gui = f"domains/{ent.value}", f"domain/{ent.value}"
    elif ent.type is E.IP:
        path, gui = f"ip_addresses/{ent.value}", f"ip-address/{ent.value}"
    elif ent.type is E.URL:
        uid = base64.urlsafe_b64encode(ent.value.encode()).decode().strip("=")
        path, gui = f"urls/{uid}", f"url/{uid}"
    else:
        path, gui = f"files/{ent.value}", f"file/{ent.value}"
    status, data = await http.json_status("GET", f"https://www.virustotal.com/api/v3/{path}",
                                          headers={"x-apikey": cfg["keys"]["virustotal"]})
    if status == 404:
        return [result(M, "intel", ent, "VirusTotal: sin análisis previos")]
    if status in (401, 403):
        return [result(M, "intel", ent, f"clave de VirusTotal rechazada (HTTP {status})", kind="error")]
    if status == 429:
        return [result(M, "intel", ent, "VirusTotal: cuota agotada (4/min en plan gratuito)", kind="error")]
    if not isinstance(data, dict) or "data" not in data:
        return [result(M, "intel", ent, f"VirusTotal no disponible (HTTP {status})", kind="error")]
    attr = data["data"].get("attributes", {})
    stats = attr.get("last_analysis_stats", {})
    mal, sus = stats.get("malicious", 0), stats.get("suspicious", 0)
    sev = Sev.HIGH if mal >= 3 else Sev.MED if mal or sus else Sev.INFO
    extra = {k: attr.get(k) for k in ("reputation", "categories", "tags", "type_description",
                                      "meaningful_name", "as_owner", "country", "registrar",
                                      "creation_date", "popular_threat_classification") if attr.get(k)}
    extra["stats"] = stats
    return [result(M, "intel", ent, f"Reputación VirusTotal: {mal} maliciosos, {sus} sospechosos "
                                    f"de {sum(stats.values()) or '?'} motores",
                   kind="finding", severity=sev, data=extra, confidence=90,
                   source=f"https://www.virustotal.com/gui/{gui}")]
