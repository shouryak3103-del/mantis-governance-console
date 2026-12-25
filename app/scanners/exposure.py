"""Exposure checks: sensitive paths, directory listing, and leaked credentials in public assets."""

from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlparse

import httpx

from ..config import HTTP_TIMEOUT, USER_AGENT
from .net import TargetNotAllowed, ensure_public_host

# (path, severity, description) - read-only GET probes, no exploitation.
SENSITIVE_PATHS: list[tuple[str, str, str]] = [
    ("/.git/config", "critical", "Exposed Git repository metadata enables full source-code reconstruction."),
    ("/.git/HEAD", "high", "Git internals are publicly readable."),
    ("/.env", "critical", "Environment file may leak API keys, database credentials and secrets."),
    ("/.env.local", "critical", "Local environment file is publicly readable."),
    ("/.env.production", "critical", "Production environment file is publicly readable."),
    ("/.aws/credentials", "critical", "AWS credential file is publicly reachable."),
    ("/.DS_Store", "low", "macOS metadata file leaks directory structure."),
    ("/server-status", "high", "Apache server-status exposes live requests and internal paths."),
    ("/phpinfo.php", "high", "phpinfo() reveals full server configuration."),
    ("/wp-config.php.bak", "critical", "WordPress config backup may contain database credentials."),
    ("/config.json", "medium", "Configuration file is publicly readable."),
    ("/docker-compose.yml", "high", "Infrastructure manifest leaks service topology and secrets."),
    ("/backup.zip", "high", "Backup archive is publicly downloadable."),
    ("/db.sql", "critical", "Database dump is publicly downloadable."),
    ("/.svn/entries", "medium", "Subversion metadata is exposed."),
    ("/actuator/env", "high", "Spring Actuator environment endpoint leaks configuration."),
    ("/package.json", "low", "Dependency manifest is public (supply-chain fingerprinting)."),
]

# Patterns are intentionally narrow to avoid false positives.
SECRET_PATTERNS: list[tuple[str, str, str]] = [
    ("OpenAI API key", r"sk-(?:proj-)?[A-Za-z0-9_\-]{20,}", "critical"),
    ("Anthropic API key", r"sk-ant-[A-Za-z0-9_\-]{20,}", "critical"),
    ("OpenRouter API key", r"sk-or-v1-[a-f0-9]{32,}", "critical"),
    ("Google API key", r"AIza[0-9A-Za-z_\-]{35}", "high"),
    ("Hugging Face token", r"hf_[A-Za-z0-9]{30,}", "high"),
    ("Replicate token", r"r8_[A-Za-z0-9]{30,}", "high"),
    ("AWS access key", r"(?:AKIA|ASIA)[0-9A-Z]{16}", "critical"),
    ("GitHub token", r"gh[pousr]_[A-Za-z0-9]{30,}", "critical"),
    ("GitHub fine-grained token", r"github_pat_[A-Za-z0-9_]{50,}", "critical"),
    ("Stripe live secret", r"sk_live_[0-9a-zA-Z]{24,}", "critical"),
    ("Slack token", r"xox[baprs]-[0-9A-Za-z\-]{10,}", "high"),
    ("SendGrid key", r"SG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}", "high"),
    ("Private key block", r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", "critical"),
    ("Supabase service key", r"service_role[^\"']{0,20}eyJ[A-Za-z0-9_\-]{20,}", "critical"),
    ("Google OAuth client secret", r"GOCSPX-[A-Za-z0-9_\-]{20,}", "high"),
]

_COMPILED = [(name, re.compile(pattern), sev) for name, pattern, sev in SECRET_PATTERNS]
SCRIPT_SRC = re.compile(r"<script[^>]+src=[\"']([^\"']+)[\"']", re.IGNORECASE)
ASSET_HINT = re.compile(r"\.(?:js|mjs|json)(?:\?|$)", re.IGNORECASE)


@dataclass
class Exposure:
    path: str
    severity: str
    description: str
    status: int
    evidence: str = ""


@dataclass
class SecretHit:
    kind: str
    severity: str
    source: str
    masked: str
    context: str


@dataclass
class ExposureReport:
    exposed: list[Exposure] = field(default_factory=list)
    secrets: list[SecretHit] = field(default_factory=list)
    directory_listing: bool = False
    robots: str = ""
    security_txt: bool = False
    assets_scanned: int = 0
    errors: list[str] = field(default_factory=list)


def same_site(candidate: str, host: str) -> bool:
    """True only for the host itself or a real subdomain of it.

    A plain suffix test is wrong: "evil-example.com" ends with "example.com" but is a
    different site, and fetching it would let a scanned page choose what we request.
    """
    candidate = (candidate or "").lower().strip(".")
    host = (host or "").lower().strip(".")
    return bool(host) and (candidate == host or candidate.endswith("." + host))


def mask(secret: str) -> str:
    if len(secret) <= 10:
        return secret[:2] + "*" * max(len(secret) - 2, 0)
    return f"{secret[:6]}…{secret[-4:]} ({len(secret)} chars)"


def scan_text(text: str, source: str) -> list[SecretHit]:
    hits: list[SecretHit] = []
    seen: set[str] = set()
    for name, rx, sev in _COMPILED:
        for match in rx.finditer(text):
            value = match.group(0)
            if value in seen:
                continue
            seen.add(value)
            start = max(match.start() - 40, 0)
            ctx = text[start : match.end() + 40].replace("\n", " ").strip()
            ctx = re.sub(re.escape(value), mask(value), ctx)
            hits.append(SecretHit(kind=name, severity=sev, source=source, masked=mask(value), context=ctx[:220]))
            if len(hits) >= 40:
                return hits
    return hits


async def _probe_path(client: httpx.AsyncClient, base: str, path: str, sev: str, desc: str) -> Exposure | None:
    try:
        resp = await client.get(base + path)
    except httpx.HTTPError:
        return None
    if resp.status_code != 200:
        return None
    body = resp.text[:4000]
    lowered = body.lower()
    # Reject soft-404 pages that return 200 with a generic error body.
    if any(token in lowered for token in ("not found", "404", "page not found", "cannot be found")) and len(body) < 600:
        return None
    if path.endswith((".zip", ".sql")) and "text/html" in resp.headers.get("content-type", ""):
        return None
    return Exposure(path=path, severity=sev, description=desc, status=resp.status_code,
                    evidence=body[:220].replace("\n", " ").strip())


async def _fetch_asset(client: httpx.AsyncClient, url: str) -> tuple[str, str]:
    try:
        resp = await client.get(url)
        if resp.status_code == 200 and len(resp.content) < 2_500_000:
            return url, resp.text
    except httpx.HTTPError:
        pass
    return url, ""


async def collect_exposure(host: str, html: str) -> ExposureReport:
    report = ExposureReport()
    base = f"https://{host}"
    async with httpx.AsyncClient(
        timeout=httpx.Timeout(HTTP_TIMEOUT, connect=8.0),
        # Redirects are not followed here: a public host can 302 to internal space and
        # have the scanner fetch it. A 3xx is reported as "not exposed", which is correct.
        follow_redirects=False,
        verify=False,
        headers={"User-Agent": USER_AGENT},
    ) as client:
        tasks = [_probe_path(client, base, p, s, d) for p, s, d in SENSITIVE_PATHS]
        robots_task = client.get(base + "/robots.txt")
        security_task = client.get(base + "/.well-known/security.txt")
        results = await asyncio.gather(*tasks, return_exceptions=True)
        for item in results:
            if isinstance(item, Exposure):
                report.exposed.append(item)
        for coro, name in ((robots_task, "robots"), (security_task, "security")):
            try:
                resp = await coro
                if resp.status_code == 200:
                    if name == "robots":
                        report.robots = resp.text[:2000]
                        lowered = resp.text.lower()
                        if "disallow: /" == lowered.strip() and len(lowered.strip()) < 20:
                            report.directory_listing = False
                    else:
                        report.security_txt = True
            except httpx.HTTPError:
                pass

        # Root HTML itself
        if html:
            report.secrets.extend(scan_text(html, f"https://{host}/"))

        # Public JS bundles are where leaked AI keys usually live.
        scripts = []
        for src in SCRIPT_SRC.findall(html or ""):
            url = urljoin(f"https://{host}/", src)
            parsed = urlparse(url)
            if parsed.scheme not in ("http", "https") or not parsed.hostname:
                continue
            if not same_site(parsed.hostname, host):
                continue
            try:
                await ensure_public_host(parsed.hostname)
            except TargetNotAllowed:
                report.errors.append(f"Skipped asset on non-public host: {parsed.hostname}")
                continue
            scripts.append(url)
        scripts = list(dict.fromkeys(scripts))[:8]
        if scripts:
            fetched = await asyncio.gather(*(_fetch_asset(client, s) for s in scripts))
            for url, body in fetched:
                if not body:
                    continue
                report.assets_scanned += 1
                report.secrets.extend(scan_text(body, url))

        # Inline scripts in the HTML are covered by the root scan above.
        listing_markers = ("index of /", "<title>directory listing for", "[to parent directory]")
        if any(m in (html or "").lower() for m in listing_markers):
            report.directory_listing = True
    return report
