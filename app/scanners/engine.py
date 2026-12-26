"""Scan orchestration: runs every check, derives findings, scores risk, packages evidence."""

from __future__ import annotations

import asyncio
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

import httpx

from ..config import HTTP_TIMEOUT, PROTECTED_DOMAINS, PROTECTED_TLDS, USER_AGENT
from . import cves, deep, exposure, net

SEVERITY_WEIGHT = {"critical": 26.0, "high": 12.0, "medium": 5.0, "low": 1.5, "info": 0.0}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
CATEGORY_LABEL = {
    "governance": "AI Governance",
    "privacy": "Data Privacy",
    "appsec": "Application Security",
    "infrastructure": "Infrastructure",
    "supplychain": "Supply Chain",
}

AI_SDK_MARKERS = (
    "openai", "anthropic", "@anthropic-ai", "cohere", "huggingface", "langchain",
    "mistral", "groq", "replicate", "pinecone", "weaviate", "openrouter",
)


@dataclass
class Finding:
    id: str
    title: str
    severity: str
    category: str
    evidence: str
    impact: str
    remediation: str
    frameworks: list[str] = field(default_factory=list)
    confidence: float = 0.9
    source: str = "scanner"


@dataclass
class ScanEvidence:
    host: str
    started_at: str
    duration_ms: int = 0
    dns: dict = field(default_factory=dict)
    tls: dict = field(default_factory=dict)
    http: dict = field(default_factory=dict)
    headers_grade: int = 0
    headers_rows: list = field(default_factory=list)
    email_auth: dict = field(default_factory=dict)
    exposure: dict = field(default_factory=dict)
    cves: list = field(default_factory=list)
    cors: dict = field(default_factory=dict)
    methods: list = field(default_factory=list)
    subdomains: list = field(default_factory=list)
    ai_surface: list = field(default_factory=list)
    deep: dict = field(default_factory=dict)
    findings: list = field(default_factory=list)
    scores: dict = field(default_factory=dict)
    errors: list = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def validate_target(raw: str) -> tuple[str, str]:
    """Normalize and authorize a target. Returns (host, error)."""
    value = (raw or "").strip().lower()
    if not value:
        return "", "Enter a domain to assess."
    value = re.sub(r"^https?://", "", value).split("/")[0].split("?")[0].split("@")[-1]
    if ":" in value and not value.startswith("["):
        value = value.split(":")[0]
    if not re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}", value):
        return "", "That does not look like a public domain (example: acme.com)."
    tld = value.rsplit(".", 1)[-1]
    if tld in PROTECTED_TLDS:
        return "", "Government and military domains are out of scope for this tool."
    root = ".".join(value.split(".")[-2:])
    if value in PROTECTED_DOMAINS or root in PROTECTED_DOMAINS:
        return "", "This domain is on the protected list and cannot be scanned."
    return value, ""


async def _check_cors(host: str) -> dict:
    try:
        async with httpx.AsyncClient(timeout=HTTP_TIMEOUT, verify=False, follow_redirects=False,
                                     headers={"User-Agent": USER_AGENT}) as client:
            resp = await client.get(f"https://{host}/", headers={"Origin": "https://mantis-probe.example"})
            acao = resp.headers.get("access-control-allow-origin", "")
            acac = resp.headers.get("access-control-allow-credentials", "")
            return {"allow_origin": acao, "allow_credentials": acac,
                    "wildcard": acao == "*", "reflected": "mantis-probe.example" in acao}
    except httpx.HTTPError as exc:
        return {"error": type(exc).__name__}


async def _check_methods(host: str) -> list[str]:
    try:
        async with httpx.AsyncClient(timeout=HTTP_TIMEOUT, verify=False, follow_redirects=False,
                                     headers={"User-Agent": USER_AGENT}) as client:
            resp = await client.request("OPTIONS", f"https://{host}/")
            allow = resp.headers.get("allow", "") or resp.headers.get("access-control-allow-methods", "")
            return [m.strip().upper() for m in allow.split(",") if m.strip()]
    except httpx.HTTPError:
        return []


async def _discover_subdomains(host: str) -> list[str]:
    """Certificate Transparency lookup. Best-effort; failures are non-fatal."""
    try:
        async with httpx.AsyncClient(timeout=9.0, headers={"User-Agent": USER_AGENT}) as client:
            resp = await client.get(f"https://crt.sh/?q=%25.{host}&output=json")
            if resp.status_code != 200:
                return []
            names: set[str] = set()
            for row in resp.json()[:400]:
                for name in str(row.get("name_value", "")).split("\n"):
                    name = name.strip().lower().lstrip("*.")
                    if name.endswith(host) and name != host and len(names) < 25:
                        names.add(name)
            return sorted(names)[:25]
    except (httpx.HTTPError, ValueError):
        return []


def _detect_ai_surface(html: str, headers: dict, packages: list) -> list[str]:
    blob = (html or "").lower() + " " + " ".join(f"{k}:{v}" for k, v in headers.items()).lower()
    blob += " " + " ".join(p.name.lower() for p in packages)
    return sorted({marker for marker in AI_SDK_MARKERS if marker in blob})


async def scan(host: str) -> ScanEvidence:
    # Defence in depth: the API validates the target, but scan() must be safe on its own.
    await net.ensure_public_host(host)
    started = datetime.now(timezone.utc)
    ev = ScanEvidence(host=host, started_at=started.isoformat())
    dns_info, http_info = await asyncio.gather(net.collect_dns(host), net.fetch_http(host))
    ev.dns = asdict(dns_info)
    ev.http = {
        "ok": http_info.ok, "status": http_info.status, "error": http_info.error,
        "final_url": http_info.final_url, "redirects": http_info.redirects,
        "https_redirect": http_info.https_redirect, "server": http_info.server,
        "powered_by": http_info.powered_by, "cookies": http_info.cookies,
        "headers": http_info.headers,
    }
    ev.tls = asdict(http_info.tls)
    if not http_info.ok:
        ev.errors.append(f"HTTPS fetch failed: {http_info.error}")
    grade, rows = net.grade_headers(http_info.headers)
    ev.headers_grade, ev.headers_rows = grade, rows

    email_task = net.check_email_auth(host, dns_info)
    exposure_task = exposure.collect_exposure(host, http_info.body_sample)
    cors_task = _check_cors(host)
    methods_task = _check_methods(host)
    subs_task = _discover_subdomains(host)
    email, expo, cors, methods, subs = await asyncio.gather(
        email_task, exposure_task, cors_task, methods_task, subs_task, return_exceptions=True
    )
    ev.email_auth = asdict(email) if isinstance(email, net.EmailAuth) else {}
    if isinstance(expo, exposure.ExposureReport):
        ev.exposure = {
            "exposed": [asdict(e) for e in expo.exposed],
            "secrets": [asdict(s) for s in expo.secrets],
            "directory_listing": expo.directory_listing,
            "security_txt": expo.security_txt,
            "assets_scanned": expo.assets_scanned,
        }
    else:
        ev.errors.append("Exposure checks failed")
    ev.cors = cors if isinstance(cors, dict) else {}
    ev.methods = methods if isinstance(methods, list) else []
    ev.subdomains = subs if isinstance(subs, list) else []

    # Dependency CVEs from a publicly reachable manifest.
    packages = cves.parse_package_json(http_info.body_sample) if http_info.body_sample else []
    pkg_body = ""
    if http_info.ok:
        try:
            async with httpx.AsyncClient(timeout=HTTP_TIMEOUT, verify=False, follow_redirects=False,
                                         headers={"User-Agent": USER_AGENT}) as client:
                r = await client.get(f"https://{host}/package.json")
                if r.status_code == 200 and "json" in r.headers.get("content-type", ""):
                    pkg_body = r.text[:300_000]
        except httpx.HTTPError:
            pass
    packages = cves.parse_package_json(pkg_body) or packages
    ev.ai_surface = _detect_ai_surface(http_info.body_sample, http_info.headers, packages)
    vulns = await cves.lookup(packages)
    ev.cves = [asdict(v) for v in vulns]

    # Deep probes need the subdomain and nameserver lists, so they run last.
    try:
        deep_report = await deep.collect(
            host,
            subdomains=ev.subdomains,
            nameservers=(ev.dns or {}).get("ns", []),
            cookies=(ev.http or {}).get("cookies", []),
        )
        ev.deep = deep_report.to_dict()
        ev.errors.extend(deep_report.errors)
    except Exception as exc:  # noqa: BLE001 - deep checks must never fail a scan
        ev.errors.append(f"Deep probes failed: {type(exc).__name__}: {exc}")
        deep_report = None

    findings = [asdict(f) for f in build_findings(ev)]
    if deep_report is not None:
        findings.extend(deep.build_findings(deep_report))
    ev.findings = _dedupe_ids(findings)
    ev.scores = score(ev.findings)
    ev.duration_ms = int((datetime.now(timezone.utc) - started).total_seconds() * 1000)
    return ev


def _dedupe_ids(findings: list[dict]) -> list[dict]:
    """Make finding ids unique: two leaked keys of the same kind shared one id."""
    seen: dict[str, int] = {}
    for item in findings:
        base = item.get("id", "FINDING")
        count = seen.get(base, 0) + 1
        seen[base] = count
        if count > 1:
            item["id"] = f"{base}-{count}"
    return findings


def _f(fid, title, sev, cat, evidence, impact, remediation, frameworks, source="scanner", confidence=0.9) -> Finding:
    return Finding(fid, title, sev, cat, evidence, impact, remediation, frameworks, confidence, source)


def build_findings(ev: ScanEvidence) -> list[Finding]:
    out: list[Finding] = []
    tls = ev.tls or {}
    http = ev.http or {}
    dns = ev.dns or {}
    email = ev.email_auth or {}
    expo = ev.exposure or {}
    headers = http.get("headers", {}) or {}

    # ---- Transport / TLS
    if tls.get("expired"):
        out.append(_f("TLS-EXPIRED", "TLS certificate has expired", "critical", "infrastructure",
                      f"Certificate for {ev.host} expired {abs(tls.get('days_remaining', 0))} days ago.",
                      "Browsers and API clients will reject connections or fall back insecurely.",
                      "Renew the certificate immediately and automate renewal with ACME.",
                      ["NIST SP 800-53 SC-12", "PCI DSS 4.1"]))
    elif tls.get("days_remaining") is not None and 0 <= tls["days_remaining"] < 14:
        out.append(_f("TLS-EXPIRING", "TLS certificate expires soon", "medium", "infrastructure",
                      f"Certificate expires in {tls['days_remaining']} days.", "Unplanned outage and trust warnings.",
                      "Renew now and verify automated renewal.", ["NIST SP 800-53 SC-12"]))
    if tls.get("self_signed"):
        out.append(_f("TLS-SELFSIGNED", "Self-signed TLS certificate", "high", "infrastructure",
                      "Issuer equals subject; chain is not publicly trusted.", "Training users to bypass warnings invites MITM.",
                      "Replace with a certificate from a trusted CA.", ["NIST SP 800-53 SC-8"]))
    if tls.get("protocol") in ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2"):
        out.append(_f("TLS-OLD", f"Deprecated TLS version negotiated ({tls.get('protocol')})", "high", "infrastructure",
                      f"Negotiated {tls.get('protocol')} with cipher {tls.get('cipher')}.",
                      "Weak protocol versions permit downgrade and known cryptographic attacks.",
                      "Require TLS 1.2+ and disable legacy protocols.", ["NIST SP 800-52r2"]))
    weak_rsa = tls.get("key_type") == "RSA" and tls.get("key_bits") and tls["key_bits"] < 2048
    weak_ec = tls.get("key_type") == "EC" and tls.get("key_bits") and tls["key_bits"] < 256
    if weak_rsa or weak_ec:
        out.append(_f("TLS-WEAKKEY", f"{tls.get('key_type')} key too small ({tls['key_bits']} bits)", "medium", "infrastructure",
                      f"Cipher {tls.get('cipher')} uses a {tls['key_bits']}-bit {tls.get('key_type')} key.",
                      "Brute-force feasibility increases.",
                      "Use ECDSA P-256 or RSA >= 2048 bits.", ["NIST SP 800-57"]))
    if not headers.get("strict-transport-security"):
        out.append(_f("HDR-HSTS", "HSTS is not enforced", "medium", "infrastructure",
                      "No Strict-Transport-Security header on the HTTPS response.",
                      "First-visit traffic can be downgraded to plain HTTP.",
                      "Send Strict-Transport-Security: max-age=31536000; includeSubDomains; preload.",
                      ["OWASP ASVS 9.1"]))
    for key, label, sev, why in (
        ("content-security-policy", "Content-Security-Policy", "high", "No CSP leaves XSS payloads unconstrained."),
        ("x-frame-options", "X-Frame-Options", "medium", "Clickjacking protection is absent."),
        ("x-content-type-options", "X-Content-Type-Options", "low", "MIME sniffing can turn uploads into script."),
        ("referrer-policy", "Referrer-Policy", "low", "Referrer data can leak to third parties."),
        ("permissions-policy", "Permissions-Policy", "low", "Browser features are not restricted."),
    ):
        if not headers.get(key):
            out.append(_f(f"HDR-{key.upper()}", f"{label} header missing", sev, "appsec",
                          f"Response headers: {', '.join(sorted(headers.keys()))[:300]}", why,
                          f"Add a {label} header with a restrictive policy.", ["OWASP Secure Headers"]))
    csp = headers.get("content-security-policy", "")
    if csp and ("unsafe-inline" in csp or "unsafe-eval" in csp):
        out.append(_f("HDR-CSP-WEAK", "CSP allows unsafe-inline or unsafe-eval", "medium", "appsec",
                      csp[:240], "The policy does not meaningfully block injected script.",
                      "Remove unsafe-inline/unsafe-eval and use nonces or hashes.", ["OWASP ASVS 14.4"]))

    # ---- Email authentication
    if not email.get("spf"):
        out.append(_f("MAIL-SPF", "No SPF record published", "high", "infrastructure",
                      f"TXT records: {dns.get('txt', [])[:4]}", "Anyone can send mail claiming to be your domain.",
                      "Publish a v=spf1 record ending in -all.", ["DMARC.org", "NIST SP 800-177"]))
    elif email.get("spf_all") in ("+all", "?all"):
        out.append(_f("MAIL-SPF-WEAK", f"SPF uses permissive '{email['spf_all']}'", "critical", "infrastructure",
                      email.get("spf", ""), "Permissive SPF authorizes spoofed senders.",
                      "Change the SPF qualifier to -all.", ["DMARC.org"]))
    if not email.get("dmarc"):
        out.append(_f("MAIL-DMARC", "No DMARC policy", "high", "infrastructure",
                      "No v=DMARC1 record at _dmarc." + ev.host, "No policy tells receivers how to handle spoofed mail.",
                      "Publish DMARC starting at p=none with reporting, then move to p=reject.", ["DMARC.org", "NIST SP 800-177"]))
    elif email.get("dmarc_policy") == "none":
        out.append(_f("MAIL-DMARC-NONE", "DMARC policy is monitor-only (p=none)", "medium", "infrastructure",
                      email.get("dmarc", ""), "Spoofed mail is observed but never blocked.",
                      "Move to p=quarantine then p=reject after reviewing reports.", ["DMARC.org"]))
    if not email.get("dkim_selectors"):
        out.append(_f("MAIL-DKIM", "No DKIM selector found", "medium", "infrastructure",
                      "Probed selectors: default, google, selector1, selector2, k1, mail.",
                      "Without DKIM, message integrity is unverifiable.",
                      "Sign outbound mail and publish the selector's public key.", ["DMARC.org"]))

    # ---- Exposure
    for item in expo.get("exposed", []) or []:
        out.append(_f(f"EXP-{item['path'].strip('/').replace('/', '-').upper() or 'ROOT'}",
                      f"Sensitive path reachable: {item['path']}", item["severity"], "appsec",
                      f"HTTP {item['status']} - {item.get('evidence', '')[:180]}",
                      item["description"], "Block the path at the edge and remove the artifact from the web root.",
                      ["OWASP Top 10 A05", "CIS Controls 4"]))
    if expo.get("directory_listing"):
        out.append(_f("EXP-DIRLIST", "Directory listing is enabled", "medium", "appsec",
                      "Response contains a directory index marker.", "File enumeration reveals structure and backups.",
                      "Disable autoindex / directory browsing.", ["OWASP Top 10 A05"]))
    for secret in expo.get("secrets", []) or []:
        out.append(_f(f"SECRET-{secret['kind'].replace(' ', '-').upper()}",
                      f"Leaked credential in public asset: {secret['kind']}", secret["severity"], "supplychain",
                      f"{secret['masked']} found in {secret['source']} :: {secret['context'][:160]}",
                      "Anyone can use this credential against your accounts, quotas and data.",
                      "Rotate the key now, remove it from client bundles, and move it server-side behind a proxy.",
                      ["OWASP LLM Top 10 LLM06", "NIST SSDF PS.1"], confidence=0.95))
        if "AI" in secret["kind"] or "OpenAI" in secret["kind"] or "Anthropic" in secret["kind"] or "Hugging" in secret["kind"]:
            out.append(_f(f"GOV-AIKEY-{secret['kind'].replace(' ', '-').upper()}",
                          "Unmanaged AI provider credential exposed", "critical", "governance",
                          f"{secret['kind']} visible in {secret['source']}.",
                          "Exposed AI keys allow cost abuse and bypass of your AI usage governance.",
                          "Rotate, proxy model calls through a gateway, and inventory the key owner.",
                          ["EU AI Act Art.15", "ISO/IEC 42001 A.8"], confidence=0.95))

    # ---- CORS / methods / cookies
    cors = ev.cors or {}
    if cors.get("wildcard") and cors.get("allow_credentials") == "true":
        out.append(_f("CORS-CREDS", "CORS allows any origin with credentials", "critical", "appsec",
                      f"ACAO={cors.get('allow_origin')} ACAC={cors.get('allow_credentials')}",
                      "Any website can read authenticated responses from your API.",
                      "Allowlist trusted origins and drop credentials for wildcard origins.",
                      ["OWASP Top 10 A01"]))
    elif cors.get("reflected"):
        out.append(_f("CORS-REFLECT", "CORS reflects arbitrary origins", "high", "appsec",
                      f"ACAO reflected attacker origin: {cors.get('allow_origin')}",
                      "Origin reflection enables cross-site data theft.", "Use a strict allowlist.",
                      ["OWASP Top 10 A01"]))
    risky = [m for m in ev.methods if m in ("TRACE", "PUT", "DELETE", "PATCH")]
    if risky:
        out.append(_f("HTTP-METHODS", f"Risky HTTP methods advertised ({', '.join(risky)})", "medium", "appsec",
                      f"Allow: {', '.join(ev.methods)}", "Unneeded write methods expand the attack surface.",
                      "Restrict methods at the edge to those the app needs.", ["OWASP ASVS 14.1"]))
    for cookie in http.get("cookies", []) or []:
        low = cookie.lower()
        missing = [flag for flag, token in (("Secure", "secure"), ("HttpOnly", "httponly"), ("SameSite", "samesite")) if token not in low]
        if missing:
            out.append(_f("COOKIE-FLAGS", f"Cookie missing {', '.join(missing)}", "medium", "appsec",
                          cookie[:160], "Cookies can be stolen via XSS or sent over plaintext.",
                          "Set Secure, HttpOnly and SameSite on all session cookies.", ["OWASP ASVS 3.4"]))

    # ---- Supply chain
    for vuln in ev.cves or []:
        out.append(_f(f"CVE-{vuln['vuln_id']}", f"{vuln['package']}@{vuln['version']}: {vuln['summary'][:90]}",
                      vuln["severity"], "supplychain",
                      f"{vuln['vuln_id']} aliases={vuln.get('aliases', [])} fixed_in={vuln.get('fixed') or 'unknown'}",
                      "Known exploitable vulnerabilities in a shipped dependency.",
                      f"Upgrade {vuln['package']} to {vuln.get('fixed') or 'the latest patched release'}.",
                      ["NIST SSDF PW.4", "ISO/IEC 27001 A.8.8"]))

    # ---- Governance
    if ev.ai_surface:
        out.append(_f("GOV-AISURFACE", "AI capability detected in public surface", "medium", "governance",
                      f"Detected AI SDK/provider markers: {', '.join(ev.ai_surface)}",
                      "Undocumented AI features create regulatory exposure and data-flow blind spots.",
                      "Register each AI system in an inventory with owner, data classes and risk tier.",
                      ["EU AI Act Art.6", "NIST AI RMF GOVERN-1", "ISO/IEC 42001 A.4"], confidence=0.75))
    if not expo.get("security_txt"):
        out.append(_f("GOV-SECTXT", "No security.txt disclosure channel", "low", "governance",
                      "/.well-known/security.txt returned no usable policy.", "Researchers cannot report findings responsibly.",
                      "Publish /.well-known/security.txt with a contact and disclosure policy.", ["RFC 9116"]))
    if http.get("server") and re.search(r"\d+\.\d+", http.get("server", "")):
        out.append(_f("INFO-BANNER", f"Server banner discloses version ({http['server'][:60]})", "low", "infrastructure",
                      f"Server: {http['server']}", "Version disclosure helps attackers target known CVEs.",
                      "Suppress version tokens in the Server header.", ["OWASP Top 10 A05"]))
    if ev.subdomains:
        out.append(_f("GOV-ASSETS", f"{len(ev.subdomains)} related subdomains discovered", "info", "governance",
                      ", ".join(ev.subdomains[:12]), "Shadow IT and forgotten assets widen the attack surface.",
                      "Confirm every discovered subdomain is owned, patched and inventoried.",
                      ["NIST AI RMF MAP-1", "CIS Controls 1"], confidence=0.8))
    if not out:
        out.append(_f("BASE-POSTURE", "No high-signal weaknesses found by automated checks", "info", "infrastructure",
                      "All automated checks passed on the probed surface.", "Automated coverage is not exhaustive.",
                      "Continue with authenticated testing and human review.", ["NIST SP 800-115"], confidence=0.6))
    out.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 5), -SEVERITY_WEIGHT.get(f.severity, 0)))
    return out


def score(findings: list[dict]) -> dict:
    per_cat: dict[str, float] = {k: 0.0 for k in CATEGORY_LABEL}
    counts = {k: 0 for k in SEVERITY_ORDER}
    for f in findings:
        sev = f.get("severity", "info")
        counts[sev] = counts.get(sev, 0) + 1
        cat = f.get("category", "infrastructure")
        per_cat[cat] = per_cat.get(cat, 0.0) + SEVERITY_WEIGHT.get(sev, 0.0) * float(f.get("confidence", 0.9))
    raw = sum(SEVERITY_WEIGHT.get(f.get("severity", "info"), 0.0) * float(f.get("confidence", 0.9)) for f in findings)
    risk = min(100.0, round(raw, 1))
    posture = max(0.0, round(100.0 - risk, 1))
    grade = "A" if posture >= 90 else "B" if posture >= 80 else "C" if posture >= 65 else "D" if posture >= 45 else "F"
    radar = {CATEGORY_LABEL[k]: round(min(100.0, 100 - min(v, 100.0)), 1) for k, v in per_cat.items()}
    return {
        "risk_score": risk,
        "posture_score": posture,
        "grade": grade,
        "counts": counts,
        "radar": radar,
        "category_risk": {CATEGORY_LABEL[k]: round(min(100.0, v), 1) for k, v in per_cat.items()},
    }


OWNER_BY_CATEGORY = {
    "governance": "AI Governance Lead",
    "privacy": "Privacy Officer",
    "appsec": "Application Security",
    "infrastructure": "Infrastructure",
    "supplychain": "Engineering",
}

COMPLIANCE_FRAMEWORKS = [
    "EU AI Act", "NIST AI RMF", "ISO/IEC 42001",
    "OWASP Top 10", "OWASP LLM Top 10", "GDPR", "CCPA", "NIST Privacy Framework",
]


def build_priorities(findings: list[dict], limit: int = 8) -> list[dict]:
    """Deterministic remediation plan used when no council runs (fast mode)."""
    ranked = sorted(
        (f for f in findings if f.get("severity") != "info"),
        key=lambda f: (SEVERITY_ORDER.get(f.get("severity", "info"), 5), f.get("category", "")),
    )
    plan: list[dict] = []
    for rank, f in enumerate(ranked[:limit], start=1):
        plan.append({
            "rank": rank,
            "action": f.get("remediation", ""),
            "severity": f.get("severity", "info"),
            "owner": OWNER_BY_CATEGORY.get(f.get("category", ""), "Security"),
            "effort": "S" if f.get("severity") == "low" else "M",
            "framework": ", ".join((f.get("frameworks") or [])[:2]) or "OWASP",
        })
    return plan


def build_compliance(findings: list[dict]) -> list[dict]:
    """Deterministic framework snapshot from the frameworks cited by findings."""
    rows: list[dict] = []
    for framework in COMPLIANCE_FRAMEWORKS:
        cited = [
            f for f in findings
            if any(framework.lower() in str(fw).lower() for fw in (f.get("frameworks") or []))
        ]
        if not cited:
            continue
        worst_finding = min(cited, key=lambda f: SEVERITY_ORDER.get(f.get("severity", "info"), 5))
        worst = SEVERITY_ORDER.get(worst_finding.get("severity", "info"), 5)
        rows.append({
            "framework": framework,
            "status": "gap" if worst <= 1 else "partial" if worst == 2 else "met",
            "note": f"{len(cited)} finding(s); worst severity {worst_finding.get('severity', 'info')}.",
        })
    return rows
