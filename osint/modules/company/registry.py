from __future__ import annotations

from urllib.parse import quote, quote_plus

from ...core.models import E, Entity, Result, Sev, result
from ...core.registry import module

M = "company.registry"


@module("registry", "company", (E.COMPANY, E.DOMAIN),
        "Registros mercantiles (OpenCorporates, BORME, Wikidata) y enlaces", max_depth=0)
async def run(ent: Entity, http, cfg) -> list[Result]:
    name = ent.value.split(".")[0] if ent.type is E.DOMAIN else ent.value
    out: list[Result] = []
    # Wikidata: gratuito y sin clave
    wd = await http.get_json("https://www.wikidata.org/w/api.php?action=wbsearchentities&format=json"
                             f"&language=es&type=item&limit=5&search={quote(name)}")
    for it in (wd or {}).get("search", [])[:5]:
        desc = it.get("description") or ""
        if any(w in desc.lower() for w in ("company", "empresa", "organization", "organización",
                                            "business", "corporation", "compañía", "brand", "marca")):
            out.append(result(M, "company", ent, f"Wikidata: {it.get('label')} — {desc}",
                              kind="finding", severity=Sev.LOW, source=it.get("concepturi"),
                              data={"id": it.get("id")}, confidence=60))
    status, data = await http.json_status(
        "GET", f"https://api.opencorporates.com/v0.4/companies/search?q={quote(name)}&per_page=10")
    if status == 200 and isinstance(data, dict):
        for c in (data.get("results") or {}).get("companies", []):
            co = c.get("company", {})
            out.append(result(M, "company", ent, f"{co.get('name')} ({co.get('jurisdiction_code')})",
                              kind="finding", severity=Sev.LOW, source=co.get("opencorporates_url"),
                              data={"numero": co.get("company_number"), "estado": co.get("current_status"),
                                    "creada": co.get("incorporation_date")}, confidence=70))
    links = {
        "OpenCorporates": f"https://opencorporates.com/companies?q={quote_plus(name)}",
        "BORME (BOE)": f"https://www.google.com/search?q={quote_plus(chr(34) + name + chr(34) + ' site:boe.es/borme')}",
        "Infoempresa": f"https://www.infoempresa.com/es-es/es/buscar?q={quote_plus(name)}",
        "LinkedIn (empresa)": f"https://www.google.com/search?q={quote_plus(chr(34) + name + chr(34) + ' site:linkedin.com/company')}",
        "Empleados en LinkedIn": f"https://www.google.com/search?q={quote_plus(chr(34) + name + chr(34) + ' site:linkedin.com/in')}",
        "Companies House (UK)": f"https://find-and-update.company-information.service.gov.uk/search?q={quote_plus(name)}",
    }
    for label, url in links.items():
        out.append(result(M, "company", ent, f"Buscar en {label}", source=url, confidence=50))
    return out
