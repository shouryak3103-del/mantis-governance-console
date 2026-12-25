"""Unit tests for the scanner engine, scoring and input handling (no network)."""

from __future__ import annotations

import pytest

from app.scanners import cves, engine, exposure, net


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("example.com", "example.com"),
        ("https://example.com/path?x=1", "example.com"),
        ("  ACME.CO.UK  ", "acme.co.uk"),
        ("user@acme.io", "acme.io"),
        ("acme.com:8443", "acme.com"),
    ],
)
def test_validate_target_accepts(raw, expected):
    host, err = engine.validate_target(raw)
    assert host == expected
    assert err == ""


@pytest.mark.parametrize(
    "raw",
    ["", "not a domain", "http://", "localhost", "127.0.0.1", "acme", "-bad.com", "a..b"],
)
def test_validate_target_rejects_malformed(raw):
    host, err = engine.validate_target(raw)
    assert host == ""
    assert err


@pytest.mark.parametrize(
    "raw", ["google.com", "https://www.google.com", "whitehouse.gov", "defense.mil", "europa.eu"]
)
def test_validate_target_blocks_protected(raw):
    host, err = engine.validate_target(raw)
    assert host == ""
    assert "protected" in err.lower() or "out of scope" in err.lower()


def test_grade_headers_scores_presence():
    score, rows = net.grade_headers({})
    assert score == 0
    assert all(not r["present"] for r in rows)

    full = {k: "x" for k in net.SECURITY_HEADERS}
    score_full, rows_full = net.grade_headers(full)
    assert score_full > 80
    assert all(r["present"] for r in rows_full)


def test_grade_headers_flags_weak_csp():
    score, rows = net.grade_headers({"content-security-policy": "default-src 'self' 'unsafe-inline'"})
    assert any(r["header"] == "CSP weakness" for r in rows)


def test_secret_scan_masks_and_detects():
    body = 'const k = "sk-proj-abcdefghijklmnopqrstuvwxyz012345"; const g = "AIza' + "A" * 35 + '";'
    hits = exposure.scan_text(body, "https://acme.com/app.js")
    kinds = {h.kind for h in hits}
    assert "OpenAI API key" in kinds
    assert "Google API key" in kinds
    for hit in hits:
        assert "…" in hit.masked or "*" in hit.masked
        assert "sk-proj-abcdefghijklmnopqrstuvwxyz012345" not in hit.context


def test_secret_scan_ignores_short_noise():
    assert exposure.scan_text("const x = 'sk-short';", "src") == []


def test_parse_package_json_extracts_versions():
    text = '{"dependencies":{"lodash":"^4.17.20","react":"18.2.0"},"devDependencies":{"vite":"~5.0.0"}}'
    pkgs = cves.parse_package_json(text)
    names = {p.name: p.version for p in pkgs}
    assert names["lodash"] == "4.17.20"
    assert names["react"] == "18.2.0"
    assert names["vite"] == "5.0.0"
    assert all(p.ecosystem == "npm" for p in pkgs)


def test_parse_package_json_handles_garbage():
    assert cves.parse_package_json("not json") == []
    assert cves.parse_package_json("[]") == []


def _evidence(**overrides):
    base = {
        "host": "acme.com",
        "started_at": "2026-01-01T00:00:00+00:00",
        "tls": {"ok": True, "protocol": "TLSv1.2", "cipher": "AES", "key_type": "RSA", "key_bits": 1024,
                "days_remaining": 5, "expired": False, "self_signed": False, "issuer": "CN=CA"},
        "http": {"ok": True, "status": 200, "headers": {}, "cookies": ["sid=abc"], "server": "nginx/1.18.0"},
        "dns": {"txt": [], "mx": [], "ns": [], "a": ["1.2.3.4"]},
        "email_auth": {"spf": None, "spf_all": None, "dmarc": None, "dmarc_policy": None, "dkim_selectors": []},
        "exposure": {"exposed": [{"path": "/.env", "severity": "critical", "description": "leak", "status": 200}],
                     "secrets": [], "directory_listing": False, "security_txt": False, "assets_scanned": 0},
        "cves": [],
        "cors": {},
        "methods": ["GET", "TRACE"],
        "subdomains": ["dev.acme.com"],
        "ai_surface": ["openai"],
    }
    base.update(overrides)
    return base


def test_build_findings_derives_expected_issues():
    ev = engine.ScanEvidence(host="acme.com", started_at="now")
    ev.tls = _evidence()["tls"]
    ev.http = _evidence()["http"]
    ev.dns = _evidence()["dns"]
    ev.email_auth = _evidence()["email_auth"]
    ev.exposure = _evidence()["exposure"]
    ev.methods = ["GET", "TRACE"]
    ev.subdomains = ["dev.acme.com"]
    ev.ai_surface = ["openai"]
    ev.cves = []
    ids = {f.id for f in engine.build_findings(ev)}
    assert "TLS-EXPIRING" in ids
    assert "TLS-WEAKKEY" in ids
    assert "MAIL-SPF" in ids
    assert "MAIL-DMARC" in ids
    assert "EXP-.ENV" in ids or any(i.startswith("EXP-") for i in ids)
    assert "HTTP-METHODS" in ids
    assert "COOKIE-FLAGS" in ids
    assert "GOV-AISURFACE" in ids
    assert "INFO-BANNER" in ids


def test_build_findings_ec_key_not_flagged_weak():
    ev = engine.ScanEvidence(host="acme.com", started_at="now")
    ev.tls = {"ok": True, "protocol": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384", "key_type": "EC",
              "key_bits": 256, "days_remaining": 90, "expired": False, "self_signed": False, "issuer": "CA"}
    ev.http = {"ok": True, "status": 200, "headers": {k: "x" for k in net.SECURITY_HEADERS}, "cookies": [],
               "server": "cloudflare"}
    ev.dns = {"txt": [], "mx": [], "ns": [], "a": []}
    ev.email_auth = {"spf": "v=spf1 -all", "spf_all": "-all", "dmarc": "v=DMARC1;p=reject",
                     "dmarc_policy": "reject", "dkim_selectors": ["default"]}
    ev.exposure = {"exposed": [], "secrets": [], "directory_listing": False, "security_txt": True, "assets_scanned": 1}
    ev.methods, ev.subdomains, ev.ai_surface, ev.cves, ev.cors = [], [], [], [], {}
    ids = {f.id for f in engine.build_findings(ev)}
    assert "TLS-WEAKKEY" not in ids
    assert "MAIL-SPF" not in ids
    assert "MAIL-DMARC" not in ids


def test_leaked_ai_key_creates_governance_finding():
    ev = engine.ScanEvidence(host="acme.com", started_at="now")
    ev.tls = {"ok": True, "protocol": "TLSv1.3", "key_type": "EC", "key_bits": 256, "days_remaining": 90}
    ev.http = {"ok": True, "status": 200, "headers": {}, "cookies": [], "server": ""}
    ev.dns = {"txt": [], "mx": [], "ns": [], "a": []}
    ev.email_auth = {"spf": "v=spf1 -all", "dmarc": "v=DMARC1;p=reject", "dmarc_policy": "reject",
                     "dkim_selectors": ["s1"]}
    ev.exposure = {"exposed": [], "directory_listing": False, "security_txt": True, "assets_scanned": 1,
                   "secrets": [{"kind": "OpenAI API key", "severity": "critical", "source": "https://acme.com/a.js",
                                "masked": "sk-pro…abcd (48 chars)", "context": "..."}]}
    ev.methods, ev.subdomains, ev.ai_surface, ev.cves, ev.cors = [], [], [], [], {}
    findings = engine.build_findings(ev)
    ids = {f.id for f in findings}
    assert any(i.startswith("GOV-AIKEY") for i in ids)
    gov = [f for f in findings if f.category == "governance"]
    assert gov, "leaked AI credential must land in the governance category"


def test_score_orders_severity():
    findings = [
        {"severity": "critical", "category": "appsec", "confidence": 1.0},
        {"severity": "low", "category": "infrastructure", "confidence": 1.0},
    ]
    result = engine.score(findings)
    assert result["risk_score"] > 20
    assert result["counts"]["critical"] == 1
    assert set(result["radar"]) == set(engine.CATEGORY_LABEL.values())
    assert 0 <= result["posture_score"] <= 100


def test_score_clean_surface_is_grade_a():
    result = engine.score([{"severity": "info", "category": "governance", "confidence": 1.0}])
    assert result["risk_score"] == 0
    assert result["grade"] == "A"


def test_mx_null_record_is_described():
    assert "no mail" in net._mx_host("0 .").lower()
    assert net._mx_host("10 mail.acme.com.") == "mail.acme.com"


def test_build_priorities_orders_by_severity_and_skips_info():
    findings = [
        {"severity": "low", "category": "appsec", "remediation": "low fix", "frameworks": []},
        {"severity": "critical", "category": "governance", "remediation": "crit fix", "frameworks": ["EU AI Act"]},
        {"severity": "info", "category": "appsec", "remediation": "noise", "frameworks": []},
    ]
    plan = engine.build_priorities(findings)
    assert [p["rank"] for p in plan] == [1, 2]
    assert plan[0]["action"] == "crit fix"
    assert plan[0]["owner"] == "AI Governance Lead"
    assert all(p["severity"] != "info" for p in plan)


def test_build_compliance_maps_worst_severity():
    findings = [
        {"severity": "high", "frameworks": ["OWASP Top 10"]},
        {"severity": "low", "frameworks": ["OWASP Top 10"]},
        {"severity": "low", "frameworks": ["GDPR"]},
    ]
    rows = {r["framework"]: r for r in engine.build_compliance(findings)}
    assert rows["OWASP Top 10"]["status"] == "gap"
    assert rows["GDPR"]["status"] == "met"


def test_build_priorities_accepts_empty_list():
    assert engine.build_priorities([]) == []
    assert engine.build_compliance([]) == []


# --------------------------------------------------------------- SSRF guard (regression)
@pytest.mark.parametrize(
    "ip,public",
    [
        ("8.8.8.8", True),
        ("2606:4700:4700::1111", True),
        ("127.0.0.1", False),
        ("10.0.0.5", False),
        ("192.168.1.1", False),
        ("172.16.0.9", False),
        ("169.254.169.254", False),
        ("100.64.1.1", False),
        ("0.0.0.0", False),
        ("::1", False),
        ("fd00::1", False),
        ("not-an-ip", False),
    ],
)
def test_is_public_ip(ip, public):
    assert net.is_public_ip(ip) is public


@pytest.mark.asyncio
async def test_ensure_public_host_rejects_loopback(monkeypatch):
    async def fake_resolve(host, rtype):
        return ["127.0.0.1"] if rtype == "A" else []

    monkeypatch.setattr(net, "_resolve", fake_resolve)
    with pytest.raises(net.TargetNotAllowed):
        await net.ensure_public_host("127.0.0.1.nip.io")


@pytest.mark.asyncio
async def test_ensure_public_host_rejects_metadata_address(monkeypatch):
    async def fake_resolve(host, rtype):
        return ["169.254.169.254"] if rtype == "A" else []

    monkeypatch.setattr(net, "_resolve", fake_resolve)
    with pytest.raises(net.TargetNotAllowed):
        await net.ensure_public_host("metadata.example.com")


@pytest.mark.asyncio
async def test_ensure_public_host_allows_public_and_mixed_fails(monkeypatch):
    async def public(host, rtype):
        return ["93.184.216.34"] if rtype == "A" else []

    monkeypatch.setattr(net, "_resolve", public)
    await net.ensure_public_host("example.com")  # must not raise

    async def mixed(host, rtype):
        if rtype == "A":
            return ["93.184.216.34"]
        return ["::1"]

    monkeypatch.setattr(net, "_resolve", mixed)
    with pytest.raises(net.TargetNotAllowed):
        await net.ensure_public_host("dual.example.com")


@pytest.mark.asyncio
async def test_ensure_public_host_rejects_unresolvable(monkeypatch):
    async def nothing(host, rtype):
        return []

    monkeypatch.setattr(net, "_resolve", nothing)
    with pytest.raises(net.TargetNotAllowed):
        await net.ensure_public_host("nxdomain.example")


@pytest.mark.asyncio
async def test_fetch_http_never_connects_to_private_host(monkeypatch):
    """The guard must short-circuit before any socket is opened."""
    async def private(host, rtype):
        return ["127.0.0.1"] if rtype == "A" else []

    monkeypatch.setattr(net, "_resolve", private)
    info = await net.fetch_http("internal.example")
    assert info.ok is False
    assert "non-public" in info.error


@pytest.mark.asyncio
async def test_inspect_tls_never_connects_to_private_host(monkeypatch):
    async def private(host, rtype):
        return ["10.1.2.3"] if rtype == "A" else []

    monkeypatch.setattr(net, "_resolve", private)
    info = await net.inspect_tls("internal.example")
    assert info.ok is False
    assert "non-public" in info.error


def test_same_site_rejects_lookalike_hosts():
    assert exposure.same_site("example.com", "example.com")
    assert exposure.same_site("cdn.example.com", "example.com")
    assert not exposure.same_site("evil-example.com", "example.com")
    assert not exposure.same_site("example.com.evil.io", "example.com")
    assert not exposure.same_site("", "example.com")


def test_finding_ids_are_unique():
    findings = [
        {"id": "SECRET-OPENAI-API-KEY", "severity": "critical"},
        {"id": "SECRET-OPENAI-API-KEY", "severity": "critical"},
        {"id": "SECRET-OPENAI-API-KEY", "severity": "critical"},
        {"id": "HDR-HSTS", "severity": "medium"},
    ]
    out = engine._dedupe_ids([dict(f) for f in findings])
    ids = [f["id"] for f in out]
    assert len(ids) == len(set(ids))
    assert ids[:3] == ["SECRET-OPENAI-API-KEY", "SECRET-OPENAI-API-KEY-2", "SECRET-OPENAI-API-KEY-3"]
    assert ids[3] == "HDR-HSTS"
