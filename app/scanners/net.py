"""Network posture checks: DNS, TLS, HTTP transport, email authentication."""

from __future__ import annotations

import asyncio
import ipaddress
import os
import re
import ssl
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timezone

import dns.asyncresolver
import dns.exception
import dns.resolver
import httpx

from ..config import HTTP_TIMEOUT, USER_AGENT


@dataclass
class TlsInfo:
    ok: bool = False
    error: str = ""
    issuer: str = ""
    subject: str = ""
    not_before: str = ""
    not_after: str = ""
    days_remaining: int | None = None
    san: list[str] = field(default_factory=list)
    protocol: str = ""
    cipher: str = ""
    key_bits: int = 0
    key_type: str = ""
    sig_alg: str = ""
    self_signed: bool = False
    expired: bool = False


@dataclass
class HttpInfo:
    ok: bool = False
    status: int = 0
    error: str = ""
    final_url: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    redirects: int = 0
    https_redirect: bool = False
    body_sample: str = ""
    server: str = ""
    powered_by: str = ""
    cookies: list[str] = field(default_factory=list)
    tls: TlsInfo = field(default_factory=TlsInfo)


@dataclass
class DnsInfo:
    a: list[str] = field(default_factory=list)
    aaaa: list[str] = field(default_factory=list)
    mx: list[str] = field(default_factory=list)
    ns: list[str] = field(default_factory=list)
    txt: list[str] = field(default_factory=list)
    cname: list[str] = field(default_factory=list)
    error: str = ""


@dataclass
class EmailAuth:
    spf: str | None = None
    spf_all: str | None = None
    dmarc: str | None = None
    dmarc_policy: str | None = None
    dkim_selectors: list[str] = field(default_factory=list)


class TargetNotAllowed(RuntimeError):
    """The host resolves to infrastructure this tool must never touch (SSRF guard)."""


async def _resolve(host: str, rtype: str) -> list[str]:
    try:
        answers = await dns.asyncresolver.resolve(host, rtype, lifetime=6.0, raise_on_no_answer=False)
        return [r.to_text().strip('"') for r in answers] if answers.rrset else []
    except (dns.exception.DNSException, Exception):  # noqa: BLE001 - DNS failures are data, not crashes
        return []


def _mx_host(record: str) -> str:
    """Extract the mail host from an MX record; '0 .' means the domain accepts no mail."""
    parts = record.split()
    host = parts[-1].rstrip(".") if parts else ""
    return host or "(null MX - domain accepts no mail)"


async def collect_dns(host: str) -> DnsInfo:
    a, aaaa, mx, ns, txt, cname = await asyncio.gather(
        _resolve(host, "A"), _resolve(host, "AAAA"), _resolve(host, "MX"),
        _resolve(host, "NS"), _resolve(host, "TXT"), _resolve(host, "CNAME"),
    )
    info = DnsInfo(a=a, aaaa=aaaa, mx=[_mx_host(m) for m in mx if m], ns=ns,
                   txt=txt, cname=cname)
    if not (a or aaaa or cname):
        info.error = "No A/AAAA/CNAME records resolved"
    return info


def _flatten(seq) -> str:
    parts = []
    for item in seq or []:
        for k, v in item:
            parts.append(f"{k}={v}")
    return ", ".join(parts)


def _read_cert(der: bytes, info: "TlsInfo") -> None:
    """Populate TlsInfo from the DER certificate using cryptography when available."""
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives.asymmetric import ec, ed25519, ed448, rsa

        cert = x509.load_der_x509_certificate(der)
        info.issuer = cert.issuer.rfc4514_string()
        info.subject = cert.subject.rfc4514_string()
        info.not_before = cert.not_valid_before_utc.isoformat()
        info.not_after = cert.not_valid_after_utc.isoformat()
        info.days_remaining = (cert.not_valid_after_utc - datetime.now(timezone.utc)).days
        info.expired = info.days_remaining < 0
        try:
            san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
            info.san = san.value.get_values_for_type(x509.DNSName)
        except x509.ExtensionNotFound:
            info.san = []
        pub = cert.public_key()
        if isinstance(pub, rsa.RSAPublicKey):
            info.key_bits, info.key_type = pub.key_size, "RSA"
        elif isinstance(pub, ec.EllipticCurvePublicKey):
            info.key_bits, info.key_type = pub.key_size, "EC"
        elif isinstance(pub, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
            info.key_bits, info.key_type = (256, "Ed25519") if isinstance(pub, ed25519.Ed25519PublicKey) else (456, "Ed448")
        hash_alg = getattr(cert, "signature_hash_algorithm", None)
        info.sig_alg = hash_alg.name if hash_alg else ""
        info.self_signed = cert.issuer == cert.subject
        return
    except Exception:  # noqa: BLE001 - fall back to the stdlib decoder
        pass
    pem = ssl.DER_cert_to_PEM_cert(der)
    # A unique path per call: a fixed name let two concurrent scans decode each other's
    # certificate and attribute the wrong issuer.
    handle = tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False)
    try:
        handle.write(pem)
        handle.close()
        decoded = ssl._ssl._test_decode_cert(handle.name)
    finally:
        try:
            os.unlink(handle.name)
        except OSError:
            pass
    info.issuer = _flatten(decoded.get("issuer", []))
    info.subject = _flatten(decoded.get("subject", []))
    info.not_before = decoded.get("notBefore", "")
    info.not_after = decoded.get("notAfter", "")
    info.san = [v for k, v in decoded.get("subjectAltName", []) if k == "DNS"]
    if info.not_after:
        exp = datetime.strptime(info.not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        info.days_remaining = (exp - datetime.now(timezone.utc)).days
        info.expired = info.days_remaining < 0
    info.self_signed = info.issuer == info.subject


async def inspect_tls(host: str, port: int = 443) -> TlsInfo:
    info = TlsInfo()
    try:
        await ensure_public_host(host)
    except TargetNotAllowed as exc:
        info.error = str(exc)
        return info
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port, ssl=ctx, server_hostname=host), 10)
    except Exception as exc:  # noqa: BLE001
        info.error = f"{type(exc).__name__}: {exc}"[:180]
        return info
    try:
        sslobj = writer.get_extra_info("ssl_object")
        der = sslobj.getpeercert(binary_form=True)
        info.protocol = sslobj.version() or ""
        cipher = sslobj.cipher()
        if cipher:
            info.cipher, _, _ = cipher
        _read_cert(der, info)
        info.ok = True
    except Exception as exc:  # noqa: BLE001
        info.error = f"cert parse failed: {exc}"[:160]
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:  # noqa: BLE001
            pass
    return info


async def fetch_http(host: str, *, path: str = "/", max_redirects: int = 5) -> HttpInfo:
    info = HttpInfo()
    url = f"https://{host}{path}"
    try:
        await ensure_public_host(host)
    except TargetNotAllowed as exc:
        info.error = str(exc)
        return info
    try:
        async with httpx.AsyncClient(
            timeout=httpx.Timeout(HTTP_TIMEOUT, connect=8.0),
            follow_redirects=False,
            verify=False,
            headers={"User-Agent": USER_AGENT, "Accept": "text/html,application/xhtml+xml"},
        ) as client:
            redirects = 0
            current = url
            while redirects <= max_redirects:
                resp = await client.get(current)
                if resp.status_code in (301, 302, 303, 307, 308) and "location" in resp.headers:
                    nxt = resp.headers["location"]
                    target = httpx.URL(current).join(nxt)
                    # A redirect can point anywhere, including internal space: re-check it.
                    await ensure_public_host(target.host)
                    current = target.human_repr()
                    redirects += 1
                    if current.startswith("http://"):
                        info.https_redirect = False
                        current = "https://" + current[len("http://"):]
                    continue
                info.status = resp.status_code
                info.final_url = current
                info.headers = {k.lower(): v for k, v in resp.headers.items()}
                info.server = info.headers.get("server", "")
                info.powered_by = info.headers.get("x-powered-by", "")
                info.cookies = resp.headers.get_list("set-cookie")
                body = resp.text[:400_000]
                info.body_sample = body
                info.redirects = redirects
                info.https_redirect = current.startswith("https://")
                info.ok = True
                break
            else:
                info.error = "Too many redirects"
    except TargetNotAllowed as exc:
        info.error = str(exc)
        return info
    except httpx.HTTPError as exc:
        info.error = f"{type(exc).__name__}: {exc}"[:180]
    info.tls = await inspect_tls(host)
    return info


async def check_email_auth(host: str, dns_info: DnsInfo) -> EmailAuth:
    auth = EmailAuth()
    for record in dns_info.txt:
        if record.lower().startswith("v=spf1"):
            auth.spf = record
            for token in record.split():
                if token.startswith("all") or token in ("-all", "~all", "?all", "+all"):
                    auth.spf_all = token
    dmarc = await _resolve(f"_dmarc.{host}", "TXT")
    for record in dmarc:
        if "v=dmarc1" in record.lower():
            auth.dmarc = record
            for part in record.split(";"):
                part = part.strip()
                if part.lower().startswith("p="):
                    auth.dmarc_policy = part.split("=", 1)[1].strip()
    selectors = ["default", "google", "selector1", "selector2", "k1", "mail", "s1", "dkim"]
    found: list[str] = []

    async def probe_selector(sel: str) -> None:
        recs = await _resolve(f"{sel}._domainkey.{host}", "TXT")
        # A valid DKIM record carries a non-empty base64 public key in p=. An empty
        # p= means the key was revoked, so it must not count as configured.
        if any(re.search(r"\bp=[A-Za-z0-9+/]{32,}", r) for r in recs):
            found.append(sel)

    await asyncio.gather(*(probe_selector(s) for s in selectors))
    auth.dkim_selectors = found
    return auth


SECURITY_HEADERS = {
    "strict-transport-security": ("HSTS", 20, "Forces HTTPS for future visits."),
    "content-security-policy": ("Content-Security-Policy", 22, "Mitigates XSS and injection."),
    "x-content-type-options": ("X-Content-Type-Options", 8, "Stops MIME sniffing."),
    "x-frame-options": ("X-Frame-Options", 10, "Prevents clickjacking."),
    "referrer-policy": ("Referrer-Policy", 8, "Limits referrer leakage."),
    "permissions-policy": ("Permissions-Policy", 6, "Restricts powerful browser features."),
    "cross-origin-opener-policy": ("Cross-Origin-Opener-Policy", 8, "Isolates browsing context."),
    "cross-origin-resource-policy": ("Cross-Origin-Resource-Policy", 6, "Restricts cross-origin embedding."),
}


def grade_headers(headers: dict[str, str]) -> tuple[int, list[dict]]:
    score, rows = 0, []
    for key, (label, weight, why) in SECURITY_HEADERS.items():
        present = key in headers
        if present:
            score += weight
        rows.append({"header": label, "present": present, "weight": weight, "why": why})
    csp = headers.get("content-security-policy", "")
    if "unsafe-inline" in csp or "unsafe-eval" in csp:
        rows.append({"header": "CSP weakness", "present": False, "weight": 0,
                     "why": "Policy allows unsafe-inline/unsafe-eval, weakening XSS protection."})
    return min(score, 100), rows


def is_public_ip(value: str) -> bool:
    """True only for globally routable unicast addresses.

    is_global already excludes private, loopback, link-local, reserved, unspecified,
    multicast and the shared 100.64/10 range, which is what an SSRF guard needs.
    """
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return ip.is_global and not ip.is_multicast


async def ensure_public_host(host: str) -> None:
    """Refuse a host that resolves anywhere inside private or reserved space.

    Called before the first packet and again before every redirect hop, so a public
    domain cannot be pointed at 127.0.0.1 or 169.254.169.254 to make the scanner
    probe its own network.
    """
    a, aaaa = await asyncio.gather(_resolve(host, "A"), _resolve(host, "AAAA"))
    addresses = [ip for ip in (a + aaaa) if ip]
    if not addresses:
        raise TargetNotAllowed(f"{host} does not resolve to a public address")
    blocked = sorted({ip for ip in addresses if not is_public_ip(ip)})
    if blocked:
        raise TargetNotAllowed(
            f"{host} resolves to a non-public address ({', '.join(blocked[:3])}); refusing to probe it"
        )
