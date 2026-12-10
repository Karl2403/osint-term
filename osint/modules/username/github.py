from __future__ import annotations

from ...core.models import E, Entity, Result, Sev, result
from ...core.registry import module

M = "username.github"


@module("github", "username", (E.USERNAME,), "Perfil de GitHub, organizaciones y correos en commits")
async def run(ent: Entity, http, cfg) -> list[Result]:
    hdrs = {"Accept": "application/vnd.github+json"}
    if cfg["keys"].get("github"):
        hdrs["Authorization"] = f"Bearer {cfg['keys']['github']}"
    status, user = await http.json_status("GET", f"https://api.github.com/users/{ent.value}",
                                          headers=hdrs)
    if status == 404:
        return []
    if status == 403:
        return [result(M, "username", ent, "GitHub: límite de peticiones agotado "
                                           "(añade 'github' en keys.yaml)", kind="error")]
    if not isinstance(user, dict) or status != 200:
        return [result(M, "username", ent, f"GitHub no disponible (HTTP {status})", kind="error")]

    out = [result(M, "username", ent, f"GitHub: {user.get('name') or ent.value}"
                                      f" · {user.get('public_repos')} repos · "
                                      f"{user.get('followers')} seguidores",
                  kind="finding", severity=Sev.MED,
                  data={k: user.get(k) for k in ("name", "company", "blog", "location", "email",
                                                 "bio", "twitter_username", "public_repos",
                                                 "followers", "created_at", "updated_at")},
                  source=user.get("html_url"), confidence=95)]
    emails: set[str] = set()
    if user.get("email"):
        emails.add(user["email"].lower())
    if user.get("blog"):
        blog = user["blog"].split("//")[-1].split("/")[0]
        d = Entity.maybe(E.DOMAIN, blog)
        if d and not d.value.endswith(("github.io", "github.com", "linkedin.com", "twitter.com", "x.com")):
            out.append(result(M, "username", ent, f"Web personal: {d.value}", kind="entity",
                              entity=d, confidence=80))
    if user.get("twitter_username"):
        out.append(result(M, "username", ent, f"Twitter/X enlazado: @{user['twitter_username']}",
                          kind="finding", severity=Sev.LOW,
                          source=f"https://x.com/{user['twitter_username']}", confidence=95))

    orgs = await http.get_json(f"https://api.github.com/users/{ent.value}/orgs", headers=hdrs)
    if isinstance(orgs, list) and orgs:
        out.append(result(M, "username", ent,
                          f"Organizaciones GitHub: {', '.join(o.get('login', '') for o in orgs[:10])}",
                          kind="finding", severity=Sev.LOW, confidence=95,
                          data={"orgs": [o.get("login") for o in orgs]}))

    # Correos de autor en eventos públicos (1 petición) y en los últimos commits de sus repos
    events = await http.get_json(
        f"https://api.github.com/users/{ent.value}/events/public?per_page=100", headers=hdrs)
    for ev in events if isinstance(events, list) else []:
        for c in ((ev.get("payload") or {}).get("commits") or []):
            em = ((c.get("author") or {}).get("email") or "").lower()
            if em:
                emails.add(em)

    repos = await http.get_json(
        f"https://api.github.com/users/{ent.value}/repos?per_page=100&sort=pushed", headers=hdrs)
    repos = [r for r in repos if isinstance(r, dict)] if isinstance(repos, list) else []
    if repos:
        langs: dict[str, int] = {}
        for r in repos:
            if r.get("language"):
                langs[r["language"]] = langs.get(r["language"], 0) + 1
        out.append(result(M, "username", ent, f"{len(repos)} repositorios públicos",
                          data={"repos": [r.get("full_name") for r in repos[:50]],
                                "lenguajes": langs}))
    for repo in [r for r in repos if not r.get("fork")][:6]:
        commits = await http.get_json(
            f"https://api.github.com/repos/{repo.get('full_name')}/commits?per_page=10", headers=hdrs)
        for c in commits if isinstance(commits, list) else []:
            if not isinstance(c, dict):
                continue
            # solo commits hechos por este usuario (no por otros colaboradores)
            if ((c.get("author") or {}).get("login") or "").lower() != ent.value:
                continue
            for who in ("author", "committer"):
                em = (((c.get("commit") or {}).get(who) or {}).get("email") or "").lower()
                if em:
                    emails.add(em)

    for em in sorted(emails):
        if "noreply" in em or em.endswith("@users.noreply.github.com"):
            continue
        e = Entity.maybe(E.EMAIL, em)
        if e:
            out.append(result(M, "username", ent, f"Correo en commits: {e.value}", kind="entity",
                              entity=e, confidence=85))
    return out
