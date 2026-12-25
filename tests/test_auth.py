"""Auth primitives: password hashing, session tokens, throttling."""

from __future__ import annotations

import time

import pytest

from app import auth


@pytest.fixture(autouse=True)
def _secret(monkeypatch):
    monkeypatch.setattr(auth, "SESSION_SECRET", "unit-test-secret")
    auth._attempts.clear()


def test_hash_and_verify_roundtrip():
    stored = auth.hash_password("correct horse battery")
    assert stored.startswith("pbkdf2_sha256$")
    assert "correct horse battery" not in stored
    assert auth.verify_password("correct horse battery", stored)


def test_verify_rejects_wrong_password():
    stored = auth.hash_password("correct horse battery")
    assert not auth.verify_password("correct horse batteru", stored)


def test_hashes_are_salted():
    assert auth.hash_password("same-password") != auth.hash_password("same-password")


def test_verify_tolerates_malformed_hash():
    for broken in ("", "garbage", "md5$1$aa$bb", "pbkdf2_sha256$notanint$aa$bb"):
        assert auth.verify_password("x", broken) is False


def test_token_roundtrip():
    user = {"id": "u1", "email": "a@b.co", "name": "A"}
    token = auth.create_token(user)
    payload = auth.read_token(token)
    assert payload["uid"] == "u1"
    assert payload["email"] == "a@b.co"


def test_token_rejects_tampering():
    user = {"id": "u1", "email": "a@b.co", "name": "A"}
    token = auth.create_token(user)
    body, sig = token.split(".")
    assert auth.read_token(body + "." + ("a" if sig[0] != "a" else "b") + sig[1:]) is None
    assert auth.read_token("not-a-token") is None


def test_token_expires(monkeypatch):
    monkeypatch.setattr(auth, "SESSION_TTL", -1.0)
    token = auth.create_token({"id": "u1", "email": "a@b.co", "name": "A"})
    assert auth.read_token(token) is None


def test_token_signed_with_other_secret_is_rejected(monkeypatch):
    token = auth.create_token({"id": "u1", "email": "a@b.co", "name": "A"})
    monkeypatch.setattr(auth, "SESSION_SECRET", "a-different-secret")
    assert auth.read_token(token) is None


def test_password_policy():
    assert auth.validate_password("short") is not None
    assert auth.validate_password(" leading-space") is not None
    assert auth.validate_password("goodpassword") is None


def test_throttle_counts_attempts():
    ip = "203.0.113.9"
    assert not auth.throttled(ip)
    for _ in range(8):
        auth.record_attempt(ip)
    assert auth.throttled(ip)
    auth.clear_attempts(ip)
    assert not auth.throttled(ip)


def test_throttle_window_expires(monkeypatch):
    ip = "203.0.113.10"
    for _ in range(8):
        auth.record_attempt(ip)
    assert auth.throttled(ip)
    later = time.time() + 400
    monkeypatch.setattr(auth.time, "time", lambda: later)
    assert not auth.throttled(ip)


def test_concurrent_boot_writes_one_secret(tmp_path, monkeypatch):
    """Two server processes booting together must agree on the signing key."""
    import threading

    monkeypatch.setattr(auth, "SESSION_SECRET", "")
    monkeypatch.setattr(auth, "_SECRET_FILE", tmp_path / ".session_secret")

    results: list[bytes] = []
    start = threading.Barrier(8)

    def reader() -> None:
        start.wait()
        results.append(auth._secret())

    threads = [threading.Thread(target=reader) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert len(results) == 8
    assert all(results), "secret must never be empty"
    assert len(set(results)) == 1, "processes disagreed on the signing secret"
