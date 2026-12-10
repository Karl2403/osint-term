from __future__ import annotations

from ...core.models import E, Entity, Result, Sev, result
from ...core.registry import module
from ...core.util import is_public_ip

M = "ip.abuseipdb"


@module("abuseipdb", "ip", (E.IP,), "Reputación y denuncias de abuso (AbuseIPDB)",
        requires_keys=("abuseipdb",))
async def run(ent: Entity, http, cfg) -> list[Result]:
    if not is_public_ip(ent.value):
        return []
    status, data = await http.json_status(
        "GET", f"https://api.abuseipdb.com/api/v2/check?ipAddress={ent.value}&maxAgeInDays=365",
        headers={"Key": cfg["keys"]["abuseipdb"]})
    if status in (401, 403, 422) or not isinstance(data, dict) or "data" not in data:
        return [result(M, "ip", ent, f"AbuseIPDB no disponible (HTTP {status})", kind="error")]
    d = data["data"]
    score = int(d.get("abuseConfidenceScore") or 0)
    sev = Sev.HIGH if score >= 75 else Sev.MED if score >= 25 else Sev.LOW if d.get("totalReports") else Sev.INFO
    return [result(M, "ip", ent, f"Denuncias AbuseIPDB: puntuación {score}/100 · "
                                 f"{d.get('totalReports')} denuncias",
                   kind="finding", severity=sev, confidence=85,
                   data={k: d.get(k) for k in ("abuseConfidenceScore", "totalReports", "usageType",
                                               "isp", "domain", "countryCode", "isTor",
                                               "lastReportedAt")},
                   source=f"https://www.abuseipdb.com/check/{ent.value}")]
