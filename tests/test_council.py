"""Offline council pipeline tests: stage failures must be recorded, never fabricated."""

from __future__ import annotations

import pytest

from app import council
from app.config import ModelSpec
from app.providers import ProviderError
from app.scanners.engine import Finding, ScanEvidence, score

SPEC = ModelSpec("stub-1", "gemini", "Stub One", "Test", "flagship")
SPEC2 = ModelSpec("stub-2", "gemini", "Stub Two", "Test", "flagship")

LENS_JSON = {
    "verdict": "Evidence shows missing headers.",
    "risk_rating": "high",
    "findings": [{"title": "Missing CSP", "severity": "high", "why": "no header", "remediation": "add CSP"}],
    "top_actions": ["add CSP"],
    "governance_gaps": ["no inventory"],
    "confidence": 0.7,
}
REVIEW_JSON = {
    "summary": "High risk due to missing CSP.",
    "risk_rating": "high",
    "findings": [{"title": "Missing CSP", "severity": "high", "remediation": "add CSP"}],
    "strengths": ["clear"],
    "top_actions": ["add CSP"],
    "confidence": 0.75,
}
PEER_JSON = {
    "scores": {"Stub One": 8, "Stub Two": 7},
    "feedback": ["solid"],
    "disagreements": [],
    "missed_risks": ["email auth"],
    "best_review": "Stub One",
}
SAFEGUARD_JSON = {
    "verdict": "pass",
    "critical_gaps": [],
    "guardrails": ["rate limit model calls"],
    "prompt_injection_risk": "low",
    "unsupported_claims": [],
    "confidence": 0.8,
}
VERDICT_JSON = {
    "headline": "Fix headers first",
    "executive_summary": "Evidence-backed summary.",
    "overall_risk": "high",
    "risk_score": 62,
    "decision": "fix-then-ship",
    "priorities": [{"rank": 1, "action": "add CSP", "severity": "high", "owner": "AppSec", "effort": "S"}],
    "compliance": [{"framework": "OWASP Top 10", "status": "gap", "note": "CSP missing"}],
    "safeguards": ["rate limit"],
    "confidence": 0.7,
}


def _evidence() -> ScanEvidence:
    findings = [
        Finding("HDR-CSP", "Missing CSP", "high", "appsec", "no header", "xss", "add CSP", ["OWASP"]),
        Finding("HDR-HSTS", "Missing HSTS", "medium", "infrastructure", "no hsts", "downgrade", "add hsts", ["OWASP"]),
    ]
    ev = ScanEvidence(host="example.com", started_at="2026-01-01T00:00:00+00:00")
    ev.findings = [f.__dict__ for f in findings]
    ev.scores = score(ev.findings)
    return ev


def _wire(monkeypatch, *, safeguard_error=False, roster=(SPEC,), review_json=REVIEW_JSON):
    async def fake_resolve_roster(emit=None):
        return list(roster), []

    async def fake_health():
        return {
            "gemini": {"configured": True, "available": True, "reason": "stub"},
            "openrouter": {"configured": False, "available": False, "reason": "stub"},
            "groq": {"configured": False, "available": False, "reason": "stub"},
        }

    async def fake_resolve(candidates, want):
        return list(roster)[:want], []

    async def fake_probe(spec):
        return True, ""

    async def fake_ask(spec, system, user, **kwargs):
        text = system.lower()
        # Order matters: the chief system prompt also mentions "safeguard".
        if "chief ai governance officer" in text:
            return VERDICT_JSON, 5
        if "peer reviewer" in text:
            return PEER_JSON, 5
        if "consolidating" in text:
            return review_json, 5
        if "safeguard agent" in text:
            if safeguard_error:
                raise ProviderError("safeguard model exploded", provider="gemini", model=spec.id)
            return SAFEGUARD_JSON, 5
        return LENS_JSON, 5

    monkeypatch.setattr(council, "resolve_roster", fake_resolve_roster)
    monkeypatch.setattr(council.llm, "health", fake_health)
    monkeypatch.setattr(council.llm, "resolve", fake_resolve)
    monkeypatch.setattr(council.llm, "probe_model", fake_probe)
    monkeypatch.setattr(council, "_ask_json", fake_ask)


async def _noop(_event):
    return None


@pytest.mark.asyncio
async def test_full_pipeline_produces_a_verdict(monkeypatch):
    _wire(monkeypatch)
    monkeypatch.setattr(council, "COUNCIL_MODE", "full")
    report = await council.run_council(_evidence(), _noop)
    assert report["verdict"]["headline"] == "Fix headers first"
    assert report["coverage"]["models_reviewed"] == 1
    assert report["coverage"]["safeguard"] is True
    assert report["safeguard"]["verdict"] == "pass"
    assert report["peer"], "peer review should have run"


@pytest.mark.asyncio
async def test_safeguard_failure_is_preserved_in_coverage(monkeypatch):
    """The coverage dict used to be overwritten wholesale, losing safeguard_failed."""
    _wire(monkeypatch, safeguard_error=True)
    monkeypatch.setattr(council, "COUNCIL_MODE", "full")
    report = await council.run_council(_evidence(), _noop)
    assert report["coverage"].get("safeguard_failed") is True
    assert report["coverage"]["safeguard"] is False
    assert any("safeguard" in e for e in report["errors"])


@pytest.mark.asyncio
async def test_synthesis_failure_falls_back_to_consensus(monkeypatch):
    _wire(monkeypatch)

    async def failing_ask(spec, system, user, **kwargs):
        if "chief ai governance officer" in system.lower():
            raise ProviderError("chief unavailable", provider="gemini", model=spec.id)
        return await _original(spec, system, user, **kwargs)

    _original = council._ask_json
    monkeypatch.setattr(council, "_ask_json", failing_ask)
    report = await council.run_council(_evidence(), _noop)
    assert report["verdict"]["degraded"] is True
    assert "unavailable" in report["verdict"]["executive_summary"].lower()
    assert report["verdict"]["priorities"], "fallback plan must still be produced"


@pytest.mark.asyncio
async def test_single_model_panel_reports_no_agreement(monkeypatch):
    _wire(monkeypatch)
    report = await council.run_council(_evidence(), _noop)
    assert report["consensus"]["agreement"] is None


@pytest.mark.asyncio
async def test_two_model_panel_reports_agreement(monkeypatch):
    _wire(monkeypatch, roster=(SPEC, SPEC2))
    report = await council.run_council(_evidence(), _noop)
    assert report["consensus"]["agreement"] == 1.0


@pytest.mark.asyncio
async def test_no_live_model_never_fabricates_a_review(monkeypatch):
    async def empty_resolve(emit=None):
        return [], [{"model": "x", "label": "X", "reason": "down"}]

    monkeypatch.setattr(council, "resolve_roster", empty_resolve)
    report = await council.run_council(_evidence(), _noop)
    # No AI review is invented...
    assert report["reviews"] == []
    assert report["coverage"]["models_reviewed"] == 0
    # ...but the assessment still ships a measured, clearly-labelled verdict.
    assert report["verdict"]["scanner_only"] is True
    assert report["verdict"]["degraded"] is True
    assert report["verdict"]["priorities"], "scanner priorities must survive"
    assert 0.0 < report["verdict"]["confidence"] <= 1.0


# ------------------------------------------------- finding corroboration clustering
def _review(label: str, *titles: str) -> dict:
    return {"label": label, "risk_rating": "high", "findings": [
        {"title": t, "severity": "medium", "remediation": "fix " + t} for t in titles
    ]}


def _consensus_of(*reviews):
    return council._consensus(list(reviews), _evidence())


def test_same_issue_with_different_wording_is_one_finding():
    out = _consensus_of(
        _review("M1", "Missing HSTS Enforcement"),
        _review("M2", "HTTP Strict Transport Security (HSTS) Not Enforced"),
        _review("M3", "Missing DKIM Selectors"),
    )
    titles = [item["title"] for item in out["corroborated_findings"]]
    assert len(titles) == 2, titles
    hsts = next(i for i in out["corroborated_findings"] if "HSTS" in i["title"] or "hsts" in i["title"].lower())
    assert hsts["support"] == "2/3"
    assert sorted(hsts["models"]) == ["M1", "M2"]


def test_security_txt_wording_variants_merge():
    out = _consensus_of(
        _review("M1", "Missing Security.txt Disclosure Channel"),
        _review("M2", "Missing Security Disclosure Channel (security.txt)"),
    )
    assert len(out["corroborated_findings"]) == 1
    assert out["corroborated_findings"][0]["support"] == "2/2"


def test_distinct_issues_are_not_merged():
    out = _consensus_of(
        _review("M1", "Missing X-Frame-Options Header"),
        _review("M2", "Missing X-Content-Type-Options Header"),
        _review("M3", "Missing Content-Security-Policy Header"),
        _review("M4", "Missing Referrer-Policy Header"),
    )
    assert len(out["corroborated_findings"]) == 4


def test_duplicate_finding_from_one_model_counts_once():
    out = _consensus_of(_review("M1", "Missing HSTS Enforcement", "Missing HSTS Enforcement"))
    item = out["corroborated_findings"][0]
    assert item["models"] == ["M1"]
    assert item["support"] == "1/1"


def test_merged_finding_keeps_worst_severity():
    reviews = [
        {"label": "M1", "risk_rating": "high", "findings": [{"title": "Missing HSTS Enforcement", "severity": "low"}]},
        {"label": "M2", "risk_rating": "high", "findings": [{"title": "HSTS Not Enforced", "severity": "critical"}]},
    ]
    out = council._consensus(reviews, _evidence())
    assert out["corroborated_findings"][0]["severity"] == "critical"


def test_fallback_risk_score_never_contradicts_the_headline():
    ev = _evidence()
    ev.scores = dict(ev.scores, risk_score=12.0)
    consensus = {"average_risk": "high", "corroborated_findings": []}
    verdict = council._fallback_verdict([], consensus, ev, "model down")
    assert verdict["overall_risk"] == "high"
    assert verdict["risk_score"] >= 65.0


# --------------------------------------------------------------- lean mode + fallback
@pytest.mark.asyncio
async def test_lean_mode_costs_one_call_per_model(monkeypatch):
    """The default mode must not spend five lens passes per model."""
    _wire(monkeypatch)
    monkeypatch.setattr(council, "COUNCIL_MODE", "lean")
    stub = council._ask_json
    calls: list[str] = []

    async def counting(spec, system, user, **kwargs):
        calls.append(spec.id)
        return await stub(spec, system, user, **kwargs)

    monkeypatch.setattr(council, "_ask_json", counting)
    report = await council.run_council(_evidence(), _noop)

    # one combined review + one synthesis
    assert len(calls) == 2, calls
    assert report["coverage"]["mode"] == "lean"
    assert report["coverage"]["models_reviewed"] == 1
    assert report["verdict"]["headline"] == "Fix headers first"
    # peer review and the separate safeguard agent are full-mode extras
    assert report["peer"] == []
    assert report["safeguard"] == {}


@pytest.mark.asyncio
async def test_dead_model_is_replaced_by_a_spare(monkeypatch):
    """A failing model must be substituted, not left as a hole in the panel."""
    async def fail_first(spec, system, user, **kwargs):
        if spec.id == "stub-1":
            raise ProviderError("model down", provider="gemini", model=spec.id)
        return dict(REVIEW_JSON), 12

    monkeypatch.setattr(council, "_ask_json", fail_first)
    report = council.CouncilReport()
    review = await council._run_with_fallback(SPEC, [SPEC2], "brief", report, _noop, True)

    assert review is not None
    assert review["model"] == "stub-2"
    assert report.substitutions == [{"from": "stub-1", "to": "stub-2"}]
    # the failed attempt is recorded, not hidden
    assert any(not p["ok"] for p in report.passes)


@pytest.mark.asyncio
async def test_lean_pass_returns_a_full_review(monkeypatch):
    async def ok(spec, system, user, **kwargs):
        return dict(REVIEW_JSON), 9

    monkeypatch.setattr(council, "_ask_json", ok)
    report = council.CouncilReport()
    review = await council._run_model_lean(SPEC, "brief", report, _noop)

    assert review["summary"] == REVIEW_JSON["summary"]
    assert review["lens_passes"] == 1
    assert review["provider"] == SPEC.provider
    assert report.passes == [{"model": "stub-1", "lens": "all", "ok": True,
                             "latency_ms": 9, "error": ""}]


@pytest.mark.asyncio
async def test_council_never_raises_even_on_an_unexpected_bug(monkeypatch):
    """The wrapper is the promise that an assessment never dead-ends."""
    async def boom(*args, **kwargs):
        raise RuntimeError("unexpected internal failure")

    monkeypatch.setattr(council, "_run_council", boom)
    report = await council.run_council(_evidence(), _noop)

    assert report["verdict"]["scanner_only"] is True
    assert report["verdict"]["priorities"], "the user still gets ranked actions"
    assert any("council:" in e for e in report["errors"])


@pytest.mark.asyncio
async def test_scanner_verdict_is_graded_and_actionable(monkeypatch):
    ev = _evidence()
    verdict = council._scanner_verdict(ev, "models offline")
    assert verdict["risk_score"] == ev.scores["risk_score"]
    assert verdict["overall_risk"] in ("critical", "high", "medium", "low")
    assert verdict["decision"] in ("ship", "fix-then-ship")
    # compliance is a real mapping, not a placeholder (it may be empty for thin evidence)
    assert isinstance(verdict["compliance"], list)
    assert verdict["priorities"], "ranked actions must come from the scanner"
    assert "models offline" in verdict["executive_summary"]
