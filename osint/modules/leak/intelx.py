from __future__ import annotations

import asyncio

from ...core.models import E, Entity, Result, Sev, result
from ...core.registry import module

M = "leak.intelx"


@module("intelx", "leak", (E.DOMAIN, E.EMAIL, E.IP, E.URL), "Filtraciones, pastes y darknet (Intelligence X)",
        requires_keys=("intelx",), max_depth=0)
async def run(ent: Entity, http, cfg) -> list[Result]:
    key = cfg["keys"]["intelx"]
    hdrs = {"x-key": key, "User-Agent": "osint-term"}
    for base in ("https://free.intelx.io", "https://2.intelx.io"):
        status, data = await http.json_status(
            "POST", f"{base}/intelligent/search", headers=hdrs, use_cache=False,
            json_body={"term": ent.value, "maxresults": 50, "media": 0, "sort": 2, "terminate": []})
        if status == 200 and isinstance(data, dict) and data.get("id"):
            break
    else:
        return [result(M, "leak", ent, f"Intelligence X rechazó la búsqueda (HTTP {status})", kind="error")]
    records: list[dict] = []
    for _ in range(6):
        await asyncio.sleep(2)
        _st, res = await http.json_status("GET", f"{base}/intelligent/search/result?id={data['id']}&limit=50",
                                          headers=hdrs, use_cache=False)
        if isinstance(res, dict):
            records.extend(res.get("records") or [])
            if res.get("status") in (1, 2):
                break
    if not records:
        return [result(M, "leak", ent, "Intelligence X: sin resultados")]
    buckets: dict[str, int] = {}
    for r in records:
        buckets[r.get("bucketh") or r.get("bucket") or "?"] = buckets.get(r.get("bucketh") or r.get("bucket") or "?", 0) + 1
    out = [result(M, "leak", ent, f"Intelligence X: {len(records)} registros ({', '.join(f'{k}: {v}' for k, v in buckets.items())})",
                  kind="finding", severity=Sev.HIGH if any("leak" in k.lower() for k in buckets) else Sev.MED,
                  data={"buckets": buckets}, confidence=75,
                  source=f"https://intelx.io/?s={ent.value}")]
    for r in records[:20]:
        out.append(result(M, "leak", ent, f"[{r.get('bucketh') or r.get('bucket')}] {(r.get('name') or '')[:90]} ({(r.get('date') or '')[:10]})",
                          kind="finding", severity=Sev.MED, confidence=70))
    return out
