"""Deep exposure probes: the defects that turn into a breach rather than a report.

These are read-only, low-volume checks against well-known paths and DNS records. Each
one maps to a failure mode that attackers actively scan for:

- subdomain takeover (dangling CNAME to an unclaimed SaaS host)
- zone transfer (AXFR) leaking the whole internal namespace
- exposed source maps (original application source and comments)
- GraphQL introspection left enabled (full schema and mutation surface)
- session cookies missing Secure / HttpOnly / SameSite (session theft)
- dangerous HTTP methods accepted (TRACE, PUT, DELETE)

Nothing here exploits anything: no payloads, no writes, no brute force.
"""

from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass, field

import dns.asyncresolver
import dns.query
import dns.resolver
import dns.zone
import httpx

from ..config import USER_AGENT

# SaaS hosts that serve a "no such app" page when the backing resource is deleted.
# A CNAME pointing at one of these without a live claim is a takeover candidate.
TAKEOVER_FINGERPRINTS: dict[str, str] = {
    "amazonaws.com": "Unclaimed S3/CloudFront origin",
    "cloudfront.net": "Unclaimed CloudFront distribution",
    "herokuapp.com": "Unclaimed Heroku app name",
    "herokudns.com": "Unclaimed Heroku DNS target",
    "github.io": "Unclaimed GitHub Pages site",
    "s3.amazonaws.com": "Unclaimed S3 bucket",
    "azurewebsites.net": "Unclaimed Azure Web App",
    "cloudapp.azure.com": "Unclaimed Azure cloud app",
    "trafficmanager.net": "Unclaimed Azure Traffic Manager",
    "blob.core.windows.net": "Unclaimed Azure blob endpoint",
    "netlify.app": "Unclaimed Netlify site",
    "netlify.com": "Unclaimed Netlify site",
    "vercel.app": "Unclaimed Vercel project",
    "vercel-dns.com": "Unclaimed Vercel DNS target",
    "surge.sh": "Unclaimed Surge site",
    "bitbucket.io": "Unclaimed Bitbucket site",
    "readthedocs.io": "Unclaimed ReadTheDocs project",
    "statuspage.io": "Unclaimed Statuspage",
    "zendesk.com": "Unclaimed Zendesk instance",
    "myshopify.com": "Unclaimed Shopify store",
    "ghost.io": "Unclaimed Ghost blog",
    "webflow.io": "Unclaimed Webflow site",
    "pantheonsite.io": "Unclaimed Pantheon site",
    "wpengine.com": "Unclaimed WP Engine site",
}

TAKEOVER_BODY_MARKERS = (
    "no such app", "there isn't a github pages site here", "repository not found",
    "no longer available", "this site is not configured", "project not found",
    "this domain is not configured", "sorry, we couldn't find that page",
    "no such bucket", "the specified bucket does not exist",
    "this heroku app is not found", "domain is not claimed",
)

# Paths that leak source code or framework internals when left public.
SOURCE_MAP_CANDIDATES = ("/static/js/app.js.map", "/assets/index.js.map", "/main.js.map")

GRAPHQL_CANDIDATES = ("/graphql", "/api/graphql", "/v1/graphql", "/query")

DANGEROUS_METHODS = ("TRACE", "PUT", "DELETE", "PATCH")


@dataclass
class DeepReport:
    host: str
    takeover: list[dict] = field(default_factory=list)
    zone_transfer: dict = field(default_factory=dict)
    source_maps: list[dict] = field(default_factory=list)
    graphql: dict = field(default_factory=dict)
    cookie_flags: list[dict] = field(default_factory=list)
    methods: dict = field(default_factory=dict)
    checks_run: int = 0
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "host": self.host,
            "takeover": self.takeover,
            "zone_transfer": self.zone_transfer,
            "source_maps": self.source_maps,
            "graphql": self.graphql,
            "cookie_flags": self.cookie_flags,
            "methods": self.methods,
            "checks_run": self.checks_run,
            "errors": self.errors,
        }


def _client() -> httpx.AsyncClient:
    return httpx.AsyncClient(
        timeout=httpx.Timeout(10.0, connect=6.0),
        follow_redirects=False,
        headers={"User-Agent": USER_AGENT},
        verify=False,  # posture reporting must still work on a broken chain
    )


async def _cnames(host: str) -> list[str]:
    try:
        answers = await dns.asyncresolver.resolve(host, "CNAME", lifetime=6.0, raise_on_no_answer=False)
        return [r.target.to_text().rstrip(".") for r in answers.rrset] if answers.rrset else []
    except Exception:  # noqa: BLE001 - DNS failures are data
        return []


async def _probe_one_takeover(name: str) -> list[dict]:
    """Check a single hostname for a dangling CNAME into an unclaimed SaaS resource."""
    out: list[dict] = []
    for target in await _cnames(name):
        fingerprint = next(
            (label for suffix, label in TAKEOVER_FINGERPRINTS.items()
             if target.endswith(suffix)), None,
        )
        if not fingerprint:
            continue
        verdict = {"subdomain": name, "cname": target, "service": fingerprint,
                   "confirmed": False, "evidence": ""}
        try:
            async with _client() as client:
                resp = await client.get(f"http://{name}")
            body = (resp.text or "")[:4000].lower()
            marker = next((m for m in TAKEOVER_BODY_MARKERS if m in body), None)
            if marker:
                verdict["confirmed"] = True
                verdict["evidence"] = f'Provider error page served ("{marker}"), HTTP {resp.status_code}'
            elif resp.status_code in (404, 410):
                verdict["evidence"] = f"HTTP {resp.status_code} from {fingerprint}"
        except Exception as exc:  # noqa: BLE001
            verdict["evidence"] = f"probe failed: {type(exc).__name__}"
        out.append(verdict)
    return out


async def _probe_takeover(host: str, subdomains: list[str]) -> list[dict]:
    """A dangling CNAME to a SaaS host that no longer serves the app is claimable.

    Hostnames are probed concurrently and capped: a monitor must finish quickly, and
    the root domain plus the handful of discovered subdomains is where this bites.
    """
    seen: list[str] = []
    for name in [host] + list(subdomains or []):
        if name and name not in seen:
            seen.append(name)
    results = await asyncio.gather(
        *(_probe_one_takeover(name) for name in seen[:10]), return_exceptions=True
    )
    found: list[dict] = []
    for outcome in results:
        if isinstance(outcome, list):
            found.extend(outcome)
    return found


async def _try_axfr(ns_host: str, host: str) -> dict | None:
    """Attempt one AXFR. A refusal (the healthy outcome) returns None."""
    try:
        answers = await dns.asyncresolver.resolve(ns_host, "A", lifetime=4.0)
        ip = answers[0].to_text()
    except Exception:  # noqa: BLE001
        return None
    try:
        zone = await asyncio.get_running_loop().run_in_executor(
            None, lambda: dns.zone.from_xfr(dns.query.xfr(ip, host, timeout=5, lifetime=6))
        )
        count = len(list(zone.nodes))
        if count:
            return {"vulnerable": True, "records": count,
                    "detail": f"{ns_host} transferred {count} records"}
    except Exception:  # noqa: BLE001 - refusal is expected
        return None
    return None


async def _probe_zone_transfer(host: str, nameservers: list[str]) -> dict:
    """AXFR should be refused. If it is not, the internal namespace is public."""
    names = [ns.rstrip(".") for ns in (nameservers or [])][:3]
    result = {"attempted": bool(names), "nameservers": names, "vulnerable": False,
              "records": 0, "detail": ""}
    if not names:
        return result
    outcomes = await asyncio.gather(*(_try_axfr(ns, host) for ns in names),
                                    return_exceptions=True)
    for outcome in outcomes:
        if isinstance(outcome, dict) and outcome.get("vulnerable"):
            result.update(outcome)
            break
    return result


async def _probe_source_maps(host: str) -> list[dict]:
    found: list[dict] = []
    async with _client() as client:
        for path in SOURCE_MAP_CANDIDATES:
            try:
                resp = await client.get(f"https://{host}{path}")
            except Exception:  # noqa: BLE001
                continue
            if resp.status_code != 200:
                continue
            ctype = resp.headers.get("content-type", "")
            if "json" not in ctype and not resp.text.lstrip().startswith("{"):
                continue
            try:
                payload = json.loads(resp.text[:2_000_000])
            except Exception:  # noqa: BLE001
                continue
            sources = payload.get("sources") or []
            if sources:
                found.append({"path": path, "sources": len(sources),
                              "sample": [str(s)[:80] for s in sources[:3]]})
    return found


async def _probe_graphql(host: str) -> dict:
    """Introspection answers with the whole schema; it should be off in production."""
    query = {"query": "{__schema{types{name}}}"}
    async with _client() as client:
        for path in GRAPHQL_CANDIDATES:
            try:
                resp = await client.post(f"https://{host}{path}", json=query,
                                         headers={"Content-Type": "application/json"})
            except Exception:  # noqa: BLE001
                continue
            if resp.status_code != 200:
                continue
            try:
                data = resp.json()
            except Exception:  # noqa: BLE001
                continue
            types = ((data or {}).get("data") or {}).get("__schema", {}).get("types")
            if types:
                return {"path": path, "introspection": True, "types": len(types)}
    return {"path": "", "introspection": False, "types": 0}


def _probe_cookie_flags(cookies: list[str]) -> list[dict]:
    issues: list[dict] = []
    for raw in cookies or []:
        lowered = raw.lower()
        name = raw.split("=", 1)[0].strip()
        missing = [
            flag for flag, present in (
                ("Secure", "secure" in lowered),
                ("HttpOnly", "httponly" in lowered),
                ("SameSite", "samesite" in lowered),
            ) if not present
        ]
        if missing:
            issues.append({"cookie": name, "missing": missing})
    return issues


async def _probe_methods(host: str) -> dict:
    allowed: list[str] = []
    async with _client() as client:
        for method in DANGEROUS_METHODS:
            try:
                resp = await client.request(method, f"https://{host}/")
            except Exception:  # noqa: BLE001
                continue
            if resp.status_code not in (400, 405, 501) and resp.status_code < 500:
                allowed.append(f"{method} {resp.status_code}")
    return {"allowed": allowed}


async def collect(host: str, *, subdomains: list[str] | None = None,
                  nameservers: list[str] | None = None,
                  cookies: list[str] | None = None) -> DeepReport:
    """Run every deep probe concurrently. Failures are recorded, never raised."""
    report = DeepReport(host=host)
    tasks = {
        "takeover": _probe_takeover(host, subdomains or []),
        "zone": _probe_zone_transfer(host, nameservers or []),
        "maps": _probe_source_maps(host),
        "graphql": _probe_graphql(host),
        "methods": _probe_methods(host),
    }
    results = await asyncio.gather(*tasks.values(), return_exceptions=True)
    for name, outcome in zip(tasks, results):
        report.checks_run += 1
        if isinstance(outcome, Exception):
            report.errors.append(f"{name}: {type(outcome).__name__}: {outcome}")
            continue
        if name == "takeover":
            report.takeover = outcome
        elif name == "zone":
            report.zone_transfer = outcome
        elif name == "maps":
            report.source_maps = outcome
        elif name == "graphql":
            report.graphql = outcome
        elif name == "methods":
            report.methods = outcome
    report.cookie_flags = _probe_cookie_flags(cookies or [])
    return report


def build_findings(deep: DeepReport) -> list[dict]:
    """Translate deep-probe evidence into the same finding shape the engine uses."""
    out: list[dict] = []

    def add(fid, title, sev, cat, evidence, impact, remediation, frameworks):
        out.append({
            "id": fid, "title": title, "severity": sev, "category": cat,
            "evidence": evidence, "impact": impact, "remediation": remediation,
            "frameworks": frameworks, "confidence": 0.9, "source": "deep",
        })

    confirmed = [t for t in deep.takeover if t.get("confirmed")]
    suspected = [t for t in deep.takeover if not t.get("confirmed") and t.get("cname")]
    for item in confirmed[:3]:
        add(
            f"deep-takeover-{item['subdomain']}",
            f"Subdomain takeover possible on {item['subdomain']}",
            "critical", "appsec",
            f"{item['subdomain']} CNAMEs to {item['cname']} ({item['service']}); "
            f"{item['evidence']}. Anyone can register that name and serve content as your brand.",
            "Full control of a hostname your customers trust: phishing, cookie theft, "
            "and interception of mail or traffic bound for that name.",
            "Remove the dangling DNS record or re-claim the service name immediately. "
            "Audit all CNAMEs against active provider accounts.",
            ["OWASP Top 10", "NIST SP 800-53"],
        )
    for item in suspected[:3]:
        add(
            f"deep-takeover-suspect-{item['subdomain']}",
            f"Dangling CNAME on {item['subdomain']} needs verification",
            "high", "appsec",
            f"{item['subdomain']} points at {item['cname']} ({item['service']}). "
            f"Provider error page not observed, so this is unconfirmed: {item['evidence']}",
            "If the backing resource is unclaimed, the name can be taken over by anyone.",
            "Confirm the provider resource still exists and is owned by you; if not, delete the record.",
            ["OWASP Top 10"],
        )

    if deep.zone_transfer.get("vulnerable"):
        add(
            "deep-axfr",
            "DNS zone transfer (AXFR) is open",
            "high", "infrastructure",
            f"{deep.zone_transfer.get('detail')} - the full zone is downloadable by anyone.",
            "Reveals internal hostnames, staging systems and mail infrastructure that are "
            "meant to be private, giving an attacker a complete target list.",
            "Restrict AXFR to authorised secondaries in the nameserver ACL, or disable it.",
            ["CIS Controls", "NIST SP 800-53"],
        )

    for item in deep.source_maps[:2]:
        add(
            f"deep-sourcemap-{item['path'].strip('/').replace('/', '-')}",
            "Source maps expose application source code",
            "medium", "appsec",
            f"{item['path']} is public and references {item['sources']} sources "
            f"(for example {', '.join(item['sample'])}).",
            "Original source, internal comments, API routes and sometimes keys become readable, "
            "removing the effort of reverse engineering the client.",
            "Stop publishing .map files in production, or restrict them to internal networks.",
            ["OWASP Top 10", "NIST SSDF"],
        )

    if deep.graphql.get("introspection"):
        add(
            "deep-graphql-introspection",
            "GraphQL introspection is enabled in production",
            "medium", "appsec",
            f"{deep.graphql.get('path')} answers introspection queries and returned "
            f"{deep.graphql.get('types')} types.",
            "Publishes the entire schema, including mutations and hidden fields, which is the "
            "starting point for crafting abuse and broken-authorisation attacks.",
            "Disable introspection outside development and enforce query depth and cost limits.",
            ["OWASP Top 10", "OWASP LLM Top 10"],
        )

    weak = [c for c in deep.cookie_flags if "Secure" in c["missing"] or "HttpOnly" in c["missing"]]
    if weak:
        detail = "; ".join(f"{c['cookie']} missing {', '.join(c['missing'])}" for c in weak[:4])
        add(
            "deep-cookie-flags",
            "Session cookies lack security attributes",
            "high" if any("HttpOnly" in c["missing"] for c in weak) else "medium",
            "appsec",
            detail,
            "A cookie without HttpOnly can be read by injected script; without Secure it can "
            "leak over plaintext; without SameSite it rides along on cross-site requests. "
            "Either path ends in session hijacking.",
            "Set Secure, HttpOnly and SameSite=Lax (or Strict) on every session cookie.",
            ["OWASP Top 10"],
        )

    if deep.methods.get("allowed"):
        add(
            "deep-http-methods",
            "Dangerous HTTP methods are accepted",
            "medium", "infrastructure",
            f"Accepted: {', '.join(deep.methods['allowed'])}",
            "TRACE reflects requests back and can assist cross-site tracing; writable methods "
            "on a static endpoint usually mean an over-permissive server or proxy.",
            "Allow only GET, HEAD and POST at the edge; return 405 for the rest.",
            ["CIS Controls"],
        )

    return out
