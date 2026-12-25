"""API surface tests: pages, auth, protected routes. Network calls are stubbed."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app import auth, main, providers, store

CREDENTIALS = {"email": "tester@mantis.dev", "name": "Test Operator", "password": "correct-horse"}


@pytest.fixture()
def client(monkeypatch, tmp_path):
    async def fake_health():
        return {
            "gemini": {"configured": True, "available": True, "reason": "stub"},
            "openrouter": {"configured": True, "available": True, "reason": "stub: free tier"},
            "groq": {"configured": False, "available": False, "reason": "stub: no key"},
        }

    monkeypatch.setattr(providers.llm, "health", fake_health)
    monkeypatch.setattr(store, "DB_PATH", tmp_path / "test.db")
    monkeypatch.setattr(auth, "SESSION_SECRET", "test-secret-not-for-production")
    with TestClient(main.app) as c:
        yield c


@pytest.fixture()
def signed_in(client):
    res = client.post("/api/auth/signup", json=CREDENTIALS)
    assert res.status_code == 200, res.text
    return client


# ------------------------------------------------------------------------ pages
def test_landing_serves(client):
    res = client.get("/")
    assert res.status_code == 200
    assert "MANTIS" in res.text
    assert "orbit" in res.text


def test_landing_redirects_when_signed_in(signed_in):
    res = signed_in.get("/", follow_redirects=False)
    assert res.status_code == 302
    assert res.headers["location"] == "/app"


def test_login_and_signup_pages_serve(client):
    for path, marker in (("/login", "Sign in"), ("/signup", "Create account")):
        res = client.get(path)
        assert res.status_code == 200
        assert marker in res.text


def test_tutorial_page_serves(client):
    res = client.get("/tutorial")
    assert res.status_code == 200
    assert "walkthrough" in res.text.lower()


def test_logo_is_svg(client):
    res = client.get("/logo.svg")
    assert res.status_code == 200
    assert "svg" in res.headers["content-type"]
    assert "<svg" in res.text


def test_app_pages_redirect_anonymous_users(client):
    for path in ("/app", "/app/scan", "/app/history", "/app/audit", "/app/settings"):
        res = client.get(path, follow_redirects=False)
        assert res.status_code == 302, path
        assert res.headers["location"] == "/login"


def test_app_pages_serve_signed_in_users(signed_in):
    for path in ("/app", "/app/scan", "/app/history", "/app/audit", "/app/settings"):
        res = signed_in.get(path)
        assert res.status_code == 200, path
        assert "shell-sidebar" in res.text


def test_unknown_page_returns_404_page(client):
    res = client.get("/does-not-exist", follow_redirects=False)
    assert res.status_code == 404
    assert "Nothing lives at this address" in res.text


# ------------------------------------------------------------------------ auth
def test_signup_creates_account_and_session(client):
    res = client.post("/api/auth/signup", json=CREDENTIALS)
    assert res.status_code == 200
    assert res.json()["user"]["email"] == CREDENTIALS["email"]
    me = client.get("/api/auth/me")
    assert me.status_code == 200
    assert me.json()["user"]["email"] == CREDENTIALS["email"]


def test_signup_rejects_duplicate_email(signed_in):
    res = signed_in.post("/api/auth/signup", json=CREDENTIALS)
    assert res.status_code == 409


def test_signup_rejects_short_password(client):
    res = client.post("/api/auth/signup", json={"email": "a@b.co", "password": "short"})
    assert res.status_code == 400
    assert "8 characters" in res.json()["detail"]


def test_signup_rejects_bad_email(client):
    res = client.post("/api/auth/signup", json={"email": "nope", "password": "longenough"})
    assert res.status_code == 400


def test_login_roundtrip(client):
    client.post("/api/auth/signup", json=CREDENTIALS)
    client.post("/api/auth/logout")
    assert client.get("/api/auth/me").status_code == 401
    res = client.post("/api/auth/login", json={"email": CREDENTIALS["email"], "password": CREDENTIALS["password"]})
    assert res.status_code == 200
    assert client.get("/api/auth/me").status_code == 200


def test_login_rejects_wrong_password(client):
    client.post("/api/auth/signup", json=CREDENTIALS)
    client.post("/api/auth/logout")
    res = client.post("/api/auth/login", json={"email": CREDENTIALS["email"], "password": "wrong-password"})
    assert res.status_code == 401


def test_demo_account_is_seeded(client):
    res = client.post("/api/auth/login", json={"email": "demo@mantis.dev", "password": "mantis-demo"})
    assert res.status_code == 200


def test_logout_clears_session(signed_in):
    assert signed_in.get("/api/auth/me").status_code == 200
    signed_in.post("/api/auth/logout")
    assert signed_in.get("/api/auth/me").status_code == 401


# ------------------------------------------------------------------- protected
def test_protected_endpoints_require_auth(client):
    for path in ("/api/scans", "/api/audit", "/api/stats", "/api/scans/abc"):
        assert client.get(path).status_code == 401, path
    assert client.post("/api/scan", json={"target": "acme.com", "authorized": True}).status_code == 401


def test_health_is_public(client):
    res = client.get("/api/health")
    assert res.status_code == 200
    body = res.json()
    assert body["status"] == "ok"
    assert set(body["providers"]) == {"gemini", "openrouter", "groq"}
    assert len(body["lenses"]) == 5


# ------------------------------------------------------------------------ scan
def test_scan_requires_authorisation(signed_in):
    res = signed_in.post("/api/scan", json={"target": "acme.com", "authorized": False})
    assert res.status_code == 403
    assert "authorised" in res.json()["detail"].lower()


def test_scan_rejects_invalid_target(signed_in):
    res = signed_in.post("/api/scan", json={"target": "not a domain", "authorized": True})
    assert res.status_code == 400


def test_scan_rejects_protected_target(signed_in):
    res = signed_in.post("/api/scan", json={"target": "whitehouse.gov", "authorized": True})
    assert res.status_code == 400
    detail = res.json()["detail"].lower()
    assert "scope" in detail or "protected" in detail


def test_scans_list_starts_empty(signed_in):
    res = signed_in.get("/api/scans")
    assert res.status_code == 200
    assert res.json()["scans"] == []


def test_stats_start_zeroed(signed_in):
    body = signed_in.get("/api/stats").json()
    assert body["scans"] == 0
    assert body["worst"] is None


def test_missing_scan_returns_404(signed_in):
    assert signed_in.get("/api/scans/does-not-exist").status_code == 404


def test_audit_records_startup_and_never_logs_unauthorised_scans(signed_in):
    signed_in.post("/api/scan", json={"target": "acme.com", "authorized": False})
    res = signed_in.get("/api/audit")
    assert res.status_code == 200
    actions = [entry["action"] for entry in res.json()["audit"]]
    assert "startup" in actions
    assert "account_created" in actions
    assert "scan_authorized" not in actions


# ------------------------------------------------------------ scan isolation
def test_scans_are_private_per_account(client):
    client.post("/api/auth/signup", json={"email": "first@mantis.dev", "password": "password-one"})
    store.save_scan("someone-else", "acme.com", "", {"scores": {"grade": "C", "risk_score": 30}})
    assert client.get("/api/scans").json()["scans"] == []
    client.post("/api/auth/logout")
    client.post("/api/auth/signup", json={"email": "second@mantis.dev", "password": "password-two"})
    assert client.get("/api/scans").json()["scans"] == []


# --------------------------------------------------- self-security headers (regression)
def test_responses_carry_security_headers(client):
    res = client.get("/")
    assert res.headers["X-Content-Type-Options"] == "nosniff"
    assert res.headers["X-Frame-Options"] == "DENY"
    assert "frame-ancestors 'none'" in res.headers["Content-Security-Policy"]
    assert "script-src 'self'" in res.headers["Content-Security-Policy"]
    assert res.headers["Referrer-Policy"] == "strict-origin-when-cross-origin"


def test_headers_applied_to_api_responses(client):
    res = client.get("/api/health")
    assert res.headers["X-Content-Type-Options"] == "nosniff"


def test_hsts_only_over_tls(client):
    plain = client.get("/")
    assert "Strict-Transport-Security" not in plain.headers
    secure = client.get("/", headers={"x-forwarded-proto": "https"})
    assert "max-age=31536000" in secure.headers["Strict-Transport-Security"]


# ------------------------------------------------ target guard at the API boundary
def test_scan_refuses_host_that_resolves_private(signed_in, monkeypatch):
    from app.scanners import net

    async def private(host, rtype):
        return ["127.0.0.1"] if rtype == "A" else []

    monkeypatch.setattr(net, "_resolve", private)
    res = signed_in.post(
        "/api/scan",
        json={"target": "127.0.0.1.nip.io", "company": "ssrf", "authorized": True, "depth": "fast"},
    )
    assert res.status_code == 400
    assert "non-public" in res.json()["detail"]


def test_blocked_scan_is_audited(signed_in, monkeypatch):
    from app.scanners import net

    async def private(host, rtype):
        return ["10.0.0.7"] if rtype == "A" else []

    monkeypatch.setattr(net, "_resolve", private)
    signed_in.post(
        "/api/scan",
        json={"target": "internal.example", "company": "x", "authorized": True, "depth": "fast"},
    )
    rows = signed_in.get("/api/audit").json()["audit"]
    blocked = [r for r in rows if r["action"] == "scan_blocked"]
    assert blocked, rows
    assert "non-public" in blocked[0]["detail"]


def test_app_pages_accept_trailing_slash(signed_in):
    res = signed_in.get("/app/history/")
    assert res.status_code == 200
    assert "Reports" in res.text


def test_unknown_app_page_trailing_slash_returns_404_page(signed_in):
    res = signed_in.get("/app/nope/", follow_redirects=False)
    assert res.status_code == 404
    assert "Nothing lives at this address" in res.text


def test_known_app_page_trailing_slash_still_serves(signed_in):
    res = signed_in.get("/app/history/", follow_redirects=False)
    assert res.status_code == 200
    assert "Reports" in res.text


def test_verify_password_rejects_absurd_iteration_count():
    # A tampered row must not be able to pin the CPU on every login attempt.
    bogus = "pbkdf2_sha256$999999999$" + "00" * 16 + "$" + "00" * 32
    assert auth.verify_password("anything", bogus) is False


def test_unknown_page_returns_404_page_not_a_redirect(client):
    res = client.get("/definitely-not-a-page", follow_redirects=False)
    assert res.status_code == 404
    assert "text/html" in res.headers["content-type"]
    assert "Nothing lives at this address" in res.text
    assert 'href="/app"' in res.text


def test_unknown_app_page_returns_404(signed_in):
    res = signed_in.get("/app/definitely-not-a-page", follow_redirects=False)
    assert res.status_code == 404
    assert "Nothing lives at this address" in res.text


def test_unknown_api_path_still_returns_json_404(client):
    res = client.get("/api/definitely-not-a-page", follow_redirects=False)
    assert res.status_code == 404
    assert res.json() == {"detail": "Not found"}


def test_404_page_carries_security_headers(client):
    res = client.get("/definitely-not-a-page")
    assert res.headers["X-Content-Type-Options"] == "nosniff"
    assert "default-src 'self'" in res.headers["Content-Security-Policy"]


def test_every_known_page_loads(signed_in):
    for page in ("/app", "/app/scan", "/app/history", "/app/audit", "/app/settings", "/app/verdict"):
        assert signed_in.get(page).status_code == 200, page
    signed_in.cookies.clear()
    for page in ("/", "/login", "/signup", "/tutorial"):
        assert signed_in.get(page).status_code == 200, page


def test_every_referenced_asset_exists(signed_in):
    import re

    seen: set[str] = set()
    pages = ["/app", "/app/scan", "/app/history", "/app/audit", "/app/settings", "/app/verdict"]
    for page in pages:
        seen.update(re.findall(r'(?:src|href)="(/static/[^"?#]+)', signed_in.get(page).text))
    signed_in.cookies.clear()
    for page in ("/", "/login", "/signup", "/tutorial"):
        seen.update(re.findall(r'(?:src|href)="(/static/[^"?#]+)', signed_in.get(page).text))
    assert len(seen) >= 6, seen
    for asset in sorted(seen):
        assert signed_in.get(asset).status_code == 200, asset


# ------------------------------------------------------------- first-run walkthrough
def test_new_account_has_not_seen_the_walkthrough(client):
    res = client.post("/api/auth/signup", json=CREDENTIALS)
    assert res.status_code == 200
    assert res.json()["user"]["tutorial_seen"] is False


def test_tutorial_seen_endpoint_marks_the_account(signed_in):
    assert signed_in.get("/api/auth/me").json()["user"]["tutorial_seen"] is False
    res = signed_in.post("/api/auth/tutorial-seen")
    assert res.status_code == 200
    assert res.json()["tutorial_seen"] is True
    assert signed_in.get("/api/auth/me").json()["user"]["tutorial_seen"] is True
    # second login must not send the user back to the walkthrough
    signed_in.post("/api/auth/logout")
    again = signed_in.post("/api/auth/login", json={"email": CREDENTIALS["email"], "password": CREDENTIALS["password"]})
    assert again.json()["user"]["tutorial_seen"] is True


def test_tutorial_seen_requires_a_session(client):
    assert client.post("/api/auth/tutorial-seen").status_code == 401


def test_migration_adds_tutorial_seen_to_a_legacy_database(monkeypatch, tmp_path):
    import sqlite3

    legacy = tmp_path / "legacy.db"
    conn = sqlite3.connect(legacy)
    conn.executescript(
        """
        CREATE TABLE users (
            id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE, name TEXT DEFAULT '',
            password_hash TEXT NOT NULL, created_at REAL NOT NULL
        );
        INSERT INTO users VALUES ('u1','old@example.com','Old','x',1.0);
        """
    )
    conn.commit()
    conn.close()

    monkeypatch.setattr(store, "DB_PATH", legacy)
    store.init_db()
    store.init_db()  # idempotent

    row = store.get_user("u1")
    assert row["tutorial_seen"] == 0
    assert row["email"] == "old@example.com"
    store.set_tutorial_seen("u1")
    assert store.get_user("u1")["tutorial_seen"] == 1


def test_tutorial_page_has_first_run_hooks(client):
    """The first-run flow depends on these ids and the welcome parameter."""
    body = client.get("/tutorial").text
    for marker in ('id="cta"', 'id="ring"', 'id="welcome-slot"', 'id="foot-note"'):
        assert marker in body, marker
    assert "tutorial.js" in body


def test_auth_page_wires_the_first_run_redirect(client):
    script = client.get("/static/js/auth.js").text
    assert "/tutorial?welcome=1" in script
    assert "tutorial_seen" in script


# ---------------------------------------------------------------- source bundle
def test_bundle_requires_a_session(client):
    res = client.get("/api/bundle")
    assert res.status_code == 401


def test_bundle_is_a_zip_of_the_app_without_secrets(signed_in):
    import io
    import re
    import zipfile

    res = signed_in.get("/api/bundle")
    assert res.status_code == 200
    assert res.headers["content-type"] == "application/zip"
    assert "attachment" in res.headers["content-disposition"]

    archive = zipfile.ZipFile(io.BytesIO(res.content))
    names = archive.namelist()
    assert any(n.endswith("app/main.py") for n in names)
    assert any(n.endswith("tests/test_api.py") for n in names)

    joined = "\n".join(names)
    assert ".env" not in [n.split("/")[-1] for n in names]
    assert not any("/data/" in n for n in names)
    assert not any("__pycache__" in n or n.endswith(".pyc") for n in names)
    assert ".venv" not in joined

    body = b"".join(archive.read(n) for n in names).decode("utf-8", "ignore")
    # Match real key material, not the prefixes: this test file ships inside the bundle,
    # so a bare `gsk_` check would match its own pattern and always fail.
    assert not re.search(r"gsk_[A-Za-z0-9]{40,}", body)
    assert not re.search(r"sk-or-v1-[a-f0-9]{32,}", body)
    assert not re.search(r"AQ\.[A-Za-z0-9_-]{30,}", body)


def test_share_link_downloads_without_a_session(client):
    from app.main import bundle_token

    res = client.get(f"/dl/{bundle_token()}")
    assert res.status_code == 200
    assert res.headers["content-type"] == "application/zip"
    assert "attachment" in res.headers["content-disposition"]
    assert res.content[:2] == b"PK"


def test_share_link_rejects_a_wrong_token(client):
    assert client.get("/dl/not-the-token").status_code == 404
    assert client.get("/dl/").status_code in (404, 405)
