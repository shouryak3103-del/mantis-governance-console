"""Sentinel tests: drift detection, alert triage and the scheduled-run guard."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app import auth, main, providers, sentinel, store

CREDENTIALS = {"email": "watcher@mantis.dev", "name": "Watcher", "password": "correct-horse"}

MONITOR = {"id": "m1", "host": "acme.test", "owner_id": "u1", "company": "Acme",
           "cadence_minutes": 60}


def payload(findings=None, grade="B", risk=40.0, days=90, takeover=None):
    return {
        "evidence": {
            "findings": findings or [],
            "tls": {"days_remaining": days},
            "deep": {"takeover": takeover or []},
        },
        "scores": {"grade": grade, "risk_score": risk, "counts": {"high": 1, "critical": 0}},
    }


BASE = [{"id": "A", "title": "Missing CSP", "severity": "medium", "evidence": "no header"}]


@pytest.fixture()
def client(monkeypatch, tmp_path):
    async def fake_health():
        return {"gemini": {"configured": True, "available": True, "reason": "stub"}}

    monkeypatch.setattr(providers.llm, "health", fake_health)
    monkeypatch.setattr(store, "DB_PATH", tmp_path / "test.db")
    monkeypatch.setattr(auth, "SESSION_SECRET", "test-secret-not-for-production")
    with TestClient(main.app) as c:
        yield c


# --- drift -----------------------------------------------------------------------
def test_first_run_is_a_baseline_not_a_regression():
    drift = sentinel.diff(None, payload(BASE, "B", 40))
    assert drift["first_run"] is True
    assert drift["risk_delta"] == 0.0
    alerts = sentinel.alert_candidates(MONITOR, drift, payload(BASE, "B", 40))
    assert [a["kind"] for a in alerts] == ["baseline"]
    assert alerts[0]["severity"] == "info"


def test_unchanged_target_is_silent():
    current = payload(BASE, "B", 40)
    drift = sentinel.diff(current, current)
    assert drift["new"] == [] and drift["resolved"] == []
    assert drift["persisting_count"] == 1
    assert sentinel.alert_candidates(MONITOR, drift, current) == []


def test_new_critical_finding_alerts_and_medium_does_not():
    now = payload(BASE + [
        {"id": "B", "title": "Takeover", "severity": "critical", "evidence": "dangling"},
        {"id": "C", "title": "Minor header", "severity": "low", "evidence": "x"},
    ], "B", 55)
    drift = sentinel.diff(payload(BASE, "B", 40), now)
    kinds = {a["kind"] for a in sentinel.alert_candidates(MONITOR, drift, now)}
    assert "new_finding" in kinds
    alerts = sentinel.alert_candidates(MONITOR, drift, now)
    new_titles = [a["title"] for a in alerts if a["kind"] == "new_finding"]
    assert any("Takeover" in t for t in new_titles)
    assert not any("Minor header" in t for t in new_titles)


def test_resolved_findings_do_not_page():
    now = payload([], "A", 5)
    drift = sentinel.diff(payload(BASE, "B", 40), now)
    assert len(drift["resolved"]) == 1
    assert sentinel.alert_candidates(MONITOR, drift, now) == []


def test_escalation_of_an_existing_finding_is_reported():
    worse = [{"id": "A", "title": "Missing CSP", "severity": "critical", "evidence": "no header"}]
    drift = sentinel.diff(payload(BASE, "B", 40), payload(worse, "B", 60))
    kinds = [a["kind"] for a in sentinel.alert_candidates(MONITOR, drift, payload(worse, "B", 60))]
    assert "escalated" in kinds


def test_grade_drop_and_cert_expiry_raise_alerts():
    now = payload(BASE, "F", 80, days=3)
    drift = sentinel.diff(payload(BASE, "A", 20, days=90), now)
    alerts = sentinel.alert_candidates(MONITOR, drift, now)
    kinds = {a["kind"] for a in alerts}
    assert {"grade_drop", "cert_expiry"} <= kinds
    cert = next(a for a in alerts if a["kind"] == "cert_expiry")
    assert cert["severity"] == "critical"


def test_confirmed_takeover_is_critical_even_without_drift():
    takeover = [{"subdomain": "shop.acme.test", "cname": "x.herokuapp.com",
                 "confirmed": True, "evidence": "no such app"}]
    now = payload(BASE, "B", 40, takeover=takeover)
    drift = sentinel.diff(payload(BASE, "B", 40, takeover=takeover), now)
    alerts = sentinel.alert_candidates(MONITOR, drift, now)
    assert any(a["kind"] == "takeover" and a["severity"] == "critical" for a in alerts)


def test_unconfirmed_takeover_does_not_alert():
    takeover = [{"subdomain": "shop.acme.test", "cname": "x.herokuapp.com", "confirmed": False}]
    now = payload(BASE, "B", 40, takeover=takeover)
    drift = sentinel.diff(payload(BASE, "B", 40, takeover=takeover), now)
    assert sentinel.alert_candidates(MONITOR, drift, now) == []


# --- storage ---------------------------------------------------------------------
def test_monitor_crud_and_due_selection(client, monkeypatch, tmp_path):
    monitor = store.create_monitor("u1", "acme.test", "Acme", 60,
                                   webhook_url="https://acme.test/hook",
                                   alert_email="sec@acme.test")
    assert store.get_monitor(monitor["id"])["host"] == "acme.test"
    assert len(store.list_monitors("u1")) == 1
    # next_run_at is now, so it is immediately due
    assert any(m["id"] == monitor["id"] for m in store.due_monitors())
    store.set_monitor_enabled(monitor["id"], "u1", False)
    assert not any(m["id"] == monitor["id"] for m in store.due_monitors())
    assert store.delete_monitor(monitor["id"], "u1") is True
    assert store.get_monitor(monitor["id"]) is None


def test_alerts_dedupe_while_open_and_allow_repeat_after_ack(client, monkeypatch, tmp_path):
    monitor = store.create_monitor("u1", "acme.test", "Acme", 60)
    first = store.add_alert(monitor, "high", "new_finding", "T", "d", "k1")
    assert first is not None
    assert store.add_alert(monitor, "high", "new_finding", "T", "d", "k1") is None
    store.acknowledge_alert(first["id"], "u1")
    assert store.add_alert(monitor, "high", "new_finding", "T", "d", "k1") is not None


# --- api -------------------------------------------------------------------------
def test_monitor_api_requires_a_session(client):
    assert client.get("/api/monitors").status_code == 401
    assert client.post("/api/monitors", json={"target": "acme.com"}).status_code == 401


def test_monitor_creation_requires_authorisation(client):
    client.post("/api/auth/signup", json=CREDENTIALS)
    res = client.post("/api/monitors", json={"target": "example.org", "authorized": False})
    assert res.status_code == 403


def test_monitor_rejects_protected_and_private_targets(client):
    client.post("/api/auth/signup", json=CREDENTIALS)
    protected = client.post("/api/monitors",
                            json={"target": "google.com", "authorized": True})
    assert protected.status_code in (400, 403)
    private = client.post("/api/monitors",
                          json={"target": "127.0.0.1", "authorized": True})
    assert private.status_code in (400, 403)


def test_tick_refuses_without_the_shared_secret(client, monkeypatch):
    monkeypatch.setattr(main, "CRON_SECRET", "")
    assert client.post("/api/sentinel/tick").status_code == 503

    monkeypatch.setattr(main, "CRON_SECRET", "s3cret")
    assert client.post("/api/sentinel/tick").status_code == 401
    assert client.post("/api/sentinel/tick",
                       headers={"x-mantis-cron": "wrong"}).status_code == 401


def test_sentinel_page_is_served_to_signed_in_users(client):
    client.post("/api/auth/signup", json=CREDENTIALS)
    page = client.get("/app/sentinel")
    assert page.status_code == 200
    assert "Sentinel" in page.text


# --- deep probes -----------------------------------------------------------------
def test_deep_findings_flag_confirmed_takeover_as_critical():
    from app.scanners import deep

    report = deep.DeepReport(host="acme.test", checks_run=5)
    report.takeover = [{"subdomain": "shop.acme.test", "cname": "x.herokuapp.com",
                        "service": "Unclaimed Heroku app name", "confirmed": True,
                        "evidence": 'Provider error page served ("no such app"), HTTP 404'}]
    findings = deep.build_findings(report)
    takeover = [f for f in findings if "takeover" in f["id"]]
    assert takeover and takeover[0]["severity"] == "critical"
    assert "shop.acme.test" in takeover[0]["title"]


def test_deep_findings_keep_unconfirmed_takeover_at_high():
    from app.scanners import deep

    report = deep.DeepReport(host="acme.test", checks_run=1)
    report.takeover = [{"subdomain": "old.acme.test", "cname": "x.herokuapp.com",
                        "service": "Unclaimed Heroku app name", "confirmed": False,
                        "evidence": "probe failed: ConnectError"}]
    findings = deep.build_findings(report)
    assert findings and findings[0]["severity"] == "high"
    assert "needs verification" in findings[0]["title"]


def test_deep_findings_cover_axfr_maps_graphql_cookies_methods():
    from app.scanners import deep

    report = deep.DeepReport(host="acme.test", checks_run=5)
    report.zone_transfer = {"attempted": True, "vulnerable": True, "records": 412,
                            "detail": "ns1.acme.test transferred 412 records"}
    report.source_maps = [{"path": "/static/js/app.js.map", "sources": 84,
                           "sample": ["webpack:///src/api/keys.ts"]}]
    report.graphql = {"path": "/graphql", "introspection": True, "types": 63}
    report.cookie_flags = [{"cookie": "session", "missing": ["HttpOnly", "SameSite"]}]
    report.methods = {"allowed": ["TRACE 200", "PUT 204"]}
    ids = {f["id"] for f in deep.build_findings(report)}
    assert {"deep-axfr", "deep-graphql-introspection", "deep-cookie-flags",
            "deep-http-methods"} <= ids
    assert any(i.startswith("deep-sourcemap") for i in ids)


def test_deep_findings_are_quiet_on_a_clean_target():
    from app.scanners import deep

    report = deep.DeepReport(host="clean.test", checks_run=5)
    report.zone_transfer = {"attempted": True, "vulnerable": False}
    report.graphql = {"path": "", "introspection": False, "types": 0}
    assert deep.build_findings(report) == []


def test_cookie_flag_detection():
    from app.scanners import deep

    issues = deep._probe_cookie_flags([
        "session=abc; Secure; HttpOnly; SameSite=Lax",
        "tracking=xyz",
    ])
    assert len(issues) == 1
    assert issues[0]["cookie"] == "tracking"
    assert set(issues[0]["missing"]) == {"Secure", "HttpOnly", "SameSite"}
