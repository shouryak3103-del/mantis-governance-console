"""Authentication: PBKDF2 password hashing, HMAC-signed session cookies, login throttling."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from pathlib import Path

from fastapi import HTTPException, Request

from . import store
from .config import STATE_DIR, SESSION_COOKIE, SESSION_SECRET, SESSION_TTL

_ITERATIONS = 260_000
_SECRET_FILE = STATE_DIR / ".session_secret"


def _secret() -> bytes:
    if SESSION_SECRET:
        return SESSION_SECRET.encode()
    _SECRET_FILE.parent.mkdir(parents=True, exist_ok=True)
    # Several server processes may boot together. Excluding each other on create means
    # exactly one secret is ever written; the rest wait for it instead of racing, which
    # would otherwise sign cookies with a secret nobody else holds.
    try:
        fd = os.open(_SECRET_FILE, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        pass
    else:
        with os.fdopen(fd, "w") as fh:
            fh.write(secrets.token_urlsafe(48))
    for _ in range(100):
        text = _SECRET_FILE.read_text().strip()
        if text:
            return text.encode()
        time.sleep(0.02)
    raise RuntimeError(f"session secret at {_SECRET_FILE} is empty")


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, _ITERATIONS)
    return f"pbkdf2_sha256${_ITERATIONS}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, iterations, salt_hex, digest_hex = stored.split("$")
        if scheme != "pbkdf2_sha256":
            return False
        rounds = int(iterations)
        # A tampered row must not be able to pin a CPU for minutes on every login attempt.
        if not 10_000 <= rounds <= 5_000_000:
            return False
        digest = hashlib.pbkdf2_hmac(
            "sha256", password.encode(), bytes.fromhex(salt_hex), rounds
        )
        return hmac.compare_digest(digest.hex(), digest_hex)
    except (ValueError, TypeError):
        return False


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def create_token(user: dict) -> str:
    payload = {
        "uid": user["id"],
        "email": user["email"],
        "name": user.get("name") or "",
        "exp": time.time() + SESSION_TTL,
    }
    body = _b64(json.dumps(payload, separators=(",", ":")).encode())
    sig = _b64(hmac.new(_secret(), body.encode(), hashlib.sha256).digest())
    return f"{body}.{sig}"


def read_token(token: str) -> dict | None:
    try:
        body, sig = token.split(".")
        expected = _b64(hmac.new(_secret(), body.encode(), hashlib.sha256).digest())
        if not hmac.compare_digest(sig, expected):
            return None
        payload = json.loads(_unb64(body))
        if float(payload.get("exp", 0)) < time.time():
            return None
        return payload
    except (ValueError, TypeError, json.JSONDecodeError):
        return None


def user_from_request(request: Request) -> dict | None:
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        return None
    payload = read_token(token)
    if not payload:
        return None
    user = store.get_user(payload["uid"])
    if user:
        return user
    # The token is HMAC-signed, so its claims are trustworthy. If the row is missing
    # from this instance's database we still honour the session instead of bouncing the
    # user back to sign-in: that redirect loop is the symptom of instance-local state.
    if payload.get("email"):
        return {
            "id": payload["uid"],
            "email": payload["email"],
            "name": payload.get("name") or "",
            "tutorial_seen": 0,
            "unpersisted": True,
        }
    return None


def require_user(request: Request) -> dict:
    user = user_from_request(request)
    if not user:
        raise HTTPException(status_code=401, detail="Sign in to continue.")
    return user


# --- login throttling -------------------------------------------------------------
_attempts: dict[str, list[float]] = {}
_WINDOW = 300.0
_LIMIT = 8


def throttled(ip: str) -> bool:
    now = time.time()
    hits = [t for t in _attempts.get(ip, []) if now - t < _WINDOW]
    _attempts[ip] = hits
    return len(hits) >= _LIMIT


def record_attempt(ip: str) -> None:
    _attempts.setdefault(ip, []).append(time.time())


def clear_attempts(ip: str) -> None:
    _attempts.pop(ip, None)


def validate_password(password: str) -> str | None:
    if len(password) < 8:
        return "Password must be at least 8 characters."
    if password.strip() != password:
        return "Password cannot start or end with spaces."
    if len(password) > 200:
        return "Password is too long."
    return None
