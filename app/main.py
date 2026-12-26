"""MANTIS web application: public pages, authenticated workspace, streaming scan API."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import time
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import auth, bundle, sentinel, store
from .config import (
    APP_NAME,
    CRON_SECRET,
    MONITOR_MIN_CADENCE,
    DEMO_EMAIL,
    DEMO_PASSWORD,
    LENSES,
    ROOT,
    SESSION_COOKIE,
    SESSION_TTL,
    SEED_DEMO,
)
from .council import run_council
from .providers import llm
from .scanners import engine, net

STATIC = ROOT / "app" / "static"
MAX_CONCURRENT_SCANS = 2
_scan_slots = asyncio.Semaphore(MAX_CONCURRENT_SCANS)


def _seed_demo_user() -> None:
    """Create the demo login once. Set MANTIS_SEED_DEMO=0 for any real deployment:
    the demo password is public, so the account must not exist on a live instance."""
    if not SEED_DEMO or store.get_user_by_email(DEMO_EMAIL):
        return
    store.create_user(DEMO_EMAIL, "Demo Operator", auth.hash_password(DEMO_PASSWORD))
    store.audit("system", "seed", target=DEMO_EMAIL, detail="Demo account created")
    print(
        f"warning: demo account {DEMO_EMAIL} created with the public demo password. "
        "Set MANTIS_SEED_DEMO=0 and delete it before exposing this instance.",
        flush=True,
    )


def bundle_token() -> str:
    """Stable share link for the source bundle, derived from the signing secret.

    Unguessable without the secret, survives restarts, and rotating
    data/.session_secret revokes every link already handed out.
    """
    return hmac.new(auth._secret(), b"mantis-bundle-download", hashlib.sha256).hexdigest()[:32]


@asynccontextmanager
async def lifespan(app: FastAPI):
    store.init_db()
    _seed_demo_user()
    store.audit("system", "startup", detail=f"{APP_NAME} started")
    print(f"[bundle] shareable download: /dl/{bundle_token()}", flush=True)
    yield
    await llm.aclose()


app = FastAPI(title=APP_NAME, version="2.0.0", lifespan=lifespan)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    """Practise the posture the scanner grades: nosniff, no framing, no referrer leakage.

    Inline styles are used throughout the UI, so style-src allows them; scripts stay
    self-only. HSTS is only sent over TLS, where it is meaningful.
    """
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
        "script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; "
        "form-action 'self'; object-src 'none'",
    )
    if _is_https(request):
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    return response


# --------------------------------------------------------------------------- models
class SignupRequest(BaseModel):
    email: str = Field(..., max_length=200)
    name: str = Field("", max_length=80)
    password: str = Field(..., max_length=200)


class LoginRequest(BaseModel):
    email: str = Field(..., max_length=200)
    password: str = Field(..., max_length=200)


class ScanRequest(BaseModel):
    target: str = Field(..., max_length=253)
    company: str = Field("", max_length=120)
    authorized: bool = False
    depth: str = Field("full", pattern="^(full|fast)$")


class MonitorRequest(BaseModel):
    """A company under continuous watch."""

    target: str = Field(..., max_length=253)
    company: str = Field("", max_length=120)
    cadence_minutes: int = Field(1440, ge=1, le=10080)
    authorized: bool = False
    webhook_url: str = Field("", max_length=500)
    alert_email: str = Field("", max_length=200)
    note: str = Field("", max_length=500)


# ---------------------------------------------------------------------------- pages
def _page(name: str) -> FileResponse:
    return FileResponse(STATIC / name, headers={"Cache-Control": "no-store"})


def _is_https(request: Request) -> bool:
    proto = request.headers.get("x-forwarded-proto", request.url.scheme)
    return proto.split(",")[0].strip() == "https"


@app.get("/")
async def landing(request: Request):
    if auth.user_from_request(request):
        return RedirectResponse("/app", status_code=302)
    return _page("index.html")


@app.get("/login")
async def login_page(request: Request):
    if auth.user_from_request(request):
        return RedirectResponse("/app", status_code=302)
    return _page("login.html")


@app.get("/signup")
async def signup_page(request: Request):
    if auth.user_from_request(request):
        return RedirectResponse("/app", status_code=302)
    return _page("signup.html")


APP_PAGES = {
    "/app": "app/index.html",
    "/app/scan": "app/scan.html",
    "/app/verdict": "app/verdict.html",
    "/app/history": "app/history.html",
    "/app/audit": "app/audit.html",
    "/app/settings": "app/settings.html",
    "/app/sentinel": "app/sentinel.html",
}


@app.get("/app")
@app.get("/app/")
async def app_home(request: Request):
    return _guarded(request, "app/index.html")


@app.get("/app/{page}/")
async def app_page_slash(page: str, request: Request):
    """Accept the trailing-slash form instead of bouncing the user to the landing page."""
    name = APP_PAGES.get(f"/app/{page}")
    if not name:
        raise HTTPException(status_code=404)
    return _guarded(request, name)


@app.get("/app/{page}")
async def app_page(page: str, request: Request):
    name = APP_PAGES.get(f"/app/{page}")
    if not name:
        raise HTTPException(status_code=404)
    return _guarded(request, name)


def _guarded(request: Request, name: str):
    if not auth.user_from_request(request):
        return RedirectResponse("/login", status_code=302)
    return _page(name)


@app.get("/404")
async def not_found_page():
    return FileResponse(STATIC / "404.html", status_code=404, headers={"Cache-Control": "no-store"})


@app.get("/tutorial")
async def tutorial(request: Request):
    return _page("tutorial.html")


@app.get("/logo.svg")
async def logo():
    return FileResponse(STATIC / "img" / "logo.svg", media_type="image/svg+xml")


# ------------------------------------------------------------------------------ auth
@app.post("/api/auth/signup")
async def signup(req: SignupRequest, request: Request, response: Response):
    email = req.email.strip().lower()
    if "@" not in email or "." not in email.split("@")[-1] or len(email) < 5:
        raise HTTPException(status_code=400, detail="Enter a valid email address.")
    problem = auth.validate_password(req.password)
    if problem:
        raise HTTPException(status_code=400, detail=problem)
    if store.get_user_by_email(email):
        raise HTTPException(status_code=409, detail="An account with that email already exists.")
    user = store.create_user(email, req.name or email.split("@")[0], auth.hash_password(req.password))
    store.audit(user["email"], "account_created", target=email)
    _set_session(response, auth.create_token(user), request)
    return {"user": _public_user(user)}


@app.post("/api/auth/login")
async def login(req: LoginRequest, request: Request, response: Response):
    ip = request.client.host if request.client else "unknown"
    if auth.throttled(ip):
        raise HTTPException(status_code=429, detail="Too many attempts. Wait a few minutes and try again.")
    user = store.get_user_by_email(req.email)
    if not user or not auth.verify_password(req.password, user["password_hash"]):
        auth.record_attempt(ip)
        store.audit(ip, "login_failed", target=req.email[:120])
        raise HTTPException(status_code=401, detail="Email or password is incorrect.")
    auth.clear_attempts(ip)
    store.audit(user["email"], "login", target=ip)
    _set_session(response, auth.create_token(user), request)
    return {"user": _public_user(user)}


@app.post("/api/auth/logout")
async def logout(request: Request, response: Response):
    user = auth.user_from_request(request)
    if user:
        store.audit(user["email"], "logout")
    response.delete_cookie(SESSION_COOKIE, path="/")
    return {"ok": True}


@app.get("/api/auth/me")
async def me(user: dict = Depends(auth.require_user)):
    return {"user": _public_user(user)}


@app.post("/api/auth/tutorial-seen")
async def tutorial_seen(user: dict = Depends(auth.require_user)):
    """Mark the first-run walkthrough as watched so it does not replay on every sign-in."""
    store.set_tutorial_seen(user["id"])
    return {"ok": True, "tutorial_seen": True}


def _set_session(response: Response, token: str, request: Request) -> None:
    response.set_cookie(
        SESSION_COOKIE,
        token,
        max_age=int(SESSION_TTL),
        httponly=True,
        samesite="lax",
        secure=_is_https(request),
        path="/",
    )


def _public_user(user: dict) -> dict:
    return {
        "id": user["id"],
        "email": user["email"],
        "name": user.get("name") or "",
        "tutorial_seen": bool(user.get("tutorial_seen")),
    }


# ------------------------------------------------------------------------------- api
@app.get("/api/health")
async def health():
    providers = await llm.health()
    return {
        "status": "ok",
        "app": APP_NAME,
        "time": time.time(),
        "providers": providers,
        "lenses": [
            {"key": l.key, "name": l.name, "focus": l.focus, "frameworks": list(l.frameworks)}
            for l in LENSES
        ],
    }


@app.get("/api/bundle")
async def source_bundle(user: dict = Depends(auth.require_user)):
    """The source tree as a zip, rebuilt per request so it always matches what is running."""
    payload, count = bundle.build_bundle()
    store.audit(user["email"], "bundle_downloaded", detail=f"files={count}")
    return Response(
        content=payload,
        media_type="application/zip",
        headers={
            "Content-Disposition": 'attachment; filename="mantis-governance-console.zip"',
            "X-Bundle-Files": str(count),
        },
    )


@app.get("/dl/{token}")
async def shared_bundle(token: str):
    """No-session download for handing the source to someone without an account."""
    if not hmac.compare_digest(token, bundle_token()):
        raise HTTPException(status_code=404, detail="Not found")
    payload, count = bundle.build_bundle()
    store.audit("share-link", "bundle_downloaded", detail=f"files={count}")
    return Response(
        content=payload,
        media_type="application/zip",
        headers={
            "Content-Disposition": 'attachment; filename="mantis-governance-console.zip"',
            "X-Bundle-Files": str(count),
        },
    )


@app.get("/api/stats")
async def stats(user: dict = Depends(auth.require_user)):
    return store.stats(user["id"])


@app.get("/api/scans")
async def scans(limit: int = 25, user: dict = Depends(auth.require_user)):
    return {"scans": store.list_scans(user["id"], max(1, min(limit, 100)))}


@app.get("/api/scans/{scan_id}")
async def scan_detail(scan_id: str, user: dict = Depends(auth.require_user)):
    payload = store.get_scan(scan_id, user["id"])
    if not payload:
        raise HTTPException(status_code=404, detail="Scan not found")
    return payload


@app.get("/api/audit")
async def audit_log(limit: int = 50, user: dict = Depends(auth.require_user)):
    return {"audit": store.recent_audit(user["email"], max(1, min(limit, 200)))}


def _deterministic_report(ev, note: str) -> dict:
    """A complete report built only from the scanner.

    Used for fast mode and as the safety net when the council cannot produce one, so an
    assessment always ends with graded posture, ranked actions and compliance mapping.
    """
    scores = ev.scores or {}
    risk = float(scores.get("risk_score", 0) or 0)
    return {
        "verdict": {
            "headline": f"Automated posture: grade {scores.get('grade', '?')}",
            "executive_summary": note,
            "overall_risk": ("critical" if risk >= 85 else "high" if risk >= 60
                             else "medium" if risk >= 30 else "low"),
            "risk_score": risk,
            "decision": "review",
            "priorities": engine.build_priorities(ev.findings),
            "compliance": engine.build_compliance(ev.findings),
            "safeguards": [], "confidence": 0.6,
            "scanner_only": True, "degraded": True,
        }
    }


@app.post("/api/scan")
async def scan(req: ScanRequest, request: Request, user: dict = Depends(auth.require_user)):
    host, error = engine.validate_target(req.target)
    if error:
        raise HTTPException(status_code=400, detail=error)
    if not req.authorized:
        raise HTTPException(
            status_code=403,
            detail="You must confirm you are authorised to assess this target.",
        )
    try:
        await net.ensure_public_host(host)
    except net.TargetNotAllowed as exc:
        store.audit(user["email"], "scan_blocked", target=host, detail=str(exc)[:300])
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    actor = user["email"]
    store.audit(actor, "scan_authorized", target=host,
                detail=f"company={req.company!r} depth={req.depth} attestation=accepted")

    async def stream():
        queue: asyncio.Queue = asyncio.Queue()

        async def emit(event: dict) -> None:
            await queue.put(event)

        async def worker() -> None:
            if _scan_slots.locked():
                await emit({"type": "phase", "phase": "queue", "status": "running",
                            "detail": "Waiting for a free assessment slot."})
            async with _scan_slots:
                ev = None
                try:
                    await emit({"type": "phase", "phase": "scan", "status": "running",
                                "detail": f"Running live checks against {host}."})
                    ev = await engine.scan(host)
                    await emit({"type": "scan", "evidence": ev.to_dict()})
                    if req.depth == "fast":
                        report = _deterministic_report(
                            ev, "Fast mode ran the deterministic scanner only. "
                                "Switch to full depth for the multi-model council.")
                    else:
                        report = await run_council(ev, emit)
                    payload = {
                        "host": host, "company": req.company, "created_at": time.time(),
                        "evidence": ev.to_dict(), "council": report, "scores": ev.scores,
                    }
                    scan_id = store.save_scan(user["id"], host, req.company, payload)
                    store.audit(actor, "scan_complete", target=host,
                                detail=f"scan_id={scan_id} grade={ev.scores.get('grade')} "
                                       f"risk={ev.scores.get('risk_score')}")
                    await emit({"type": "saved", "scan_id": scan_id})
                    await emit({"type": "done"})
                except asyncio.CancelledError:
                    store.audit(actor, "scan_cancelled", target=host)
                    raise
                except net.TargetNotAllowed as exc:
                    store.audit(actor, "scan_blocked", target=host, detail=str(exc)[:300])
                    await emit({"type": "error", "message": str(exc)})
                    await emit({"type": "done"})
                except Exception as exc:  # noqa: BLE001 - report the failure honestly
                    detail = f"{type(exc).__name__}: {exc}"[:400]
                    store.audit(actor, "scan_error", target=host, detail=detail)
                    # If the live scan already produced evidence, an assessment is still
                    # possible: fall back to the deterministic report and save it.
                    if ev is not None:
                        try:
                            report = _deterministic_report(
                                ev, "The multi-model council could not complete, so this report "
                                    "is the deterministic scanner result. The graded posture and "
                                    "priorities below are measured, not simulated.")
                            payload = {
                                "host": host, "company": req.company, "created_at": time.time(),
                                "evidence": ev.to_dict(), "council": report, "scores": ev.scores,
                                "degraded": True, "degraded_reason": detail,
                            }
                            scan_id = store.save_scan(user["id"], host, req.company, payload)
                            await emit({"type": "verdict", "verdict": report["verdict"]})
                            await emit({"type": "saved", "scan_id": scan_id, "degraded": True})
                            await emit({"type": "done"})
                            return
                        except Exception as inner:  # noqa: BLE001
                            detail = f"{detail}; fallback failed: {inner}"
                    await emit({"type": "error", "message": detail})
                    await emit({"type": "done"})
                finally:
                    await queue.put(None)

        task = asyncio.create_task(worker())

        async def gen():
            try:
                while True:
                    item = await queue.get()
                    if item is None:
                        break
                    yield f"data: {json.dumps(item, default=str)}\n\n"
                    if await request.is_disconnected():
                        task.cancel()
                        break
            finally:
                if not task.done():
                    task.cancel()

        async for chunk in gen():
            yield chunk

    return StreamingResponse(stream(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


# -------------------------------------------------------------------------- sentinel
@app.get("/api/sentinel/summary")
async def sentinel_summary(user: dict = Depends(auth.require_user)):
    return store.sentinel_summary(user["id"])


@app.get("/api/monitors")
async def list_monitors(user: dict = Depends(auth.require_user)):
    monitors = store.list_monitors(user["id"])
    for monitor in monitors:
        run = store.last_run(monitor["id"])
        monitor["last_drift"] = (run or {}).get("drift") or {}
        monitor["last_run_id"] = (run or {}).get("id")
    return {"monitors": monitors}


@app.post("/api/monitors")
async def create_monitor(req: MonitorRequest, user: dict = Depends(auth.require_user)):
    host, error = engine.validate_target(req.target)
    if error:
        raise HTTPException(status_code=400, detail=error)
    if not req.authorized:
        raise HTTPException(
            status_code=403,
            detail="Continuous monitoring needs the same authorisation as a scan. "
                   "Confirm you are authorised to assess this target.",
        )
    try:
        await net.ensure_public_host(host)
    except net.TargetNotAllowed as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if req.webhook_url and not req.webhook_url.startswith(("https://", "http://")):
        raise HTTPException(status_code=400, detail="Webhook URL must be an http(s) address.")
    if req.alert_email and "@" not in req.alert_email:
        raise HTTPException(status_code=400, detail="Enter a valid alert email address.")
    if req.cadence_minutes < MONITOR_MIN_CADENCE:
        raise HTTPException(
            status_code=400,
            detail=f"The shortest supported cadence is {MONITOR_MIN_CADENCE} minutes.",
        )

    monitor = store.create_monitor(
        user["id"], host, req.company, req.cadence_minutes,
        webhook_url=req.webhook_url, alert_email=req.alert_email, note=req.note,
    )
    store.audit(user["email"], "monitor_created", target=host,
                detail=f"cadence={req.cadence_minutes}m webhook={bool(req.webhook_url)} "
                       f"email={bool(req.alert_email)}")
    # Establish the baseline immediately so the first real tick has something to diff.
    first = await sentinel.run_monitor(monitor, actor=user["email"])
    monitor = store.get_monitor(monitor["id"]) or monitor
    monitor["last_drift"] = first.get("drift") or {}
    return {"monitor": monitor, "baseline": first}


@app.post("/api/monitors/{monitor_id}/run")
async def run_monitor_now(monitor_id: str, user: dict = Depends(auth.require_user)):
    monitor = store.get_monitor(monitor_id)
    if not monitor or monitor["owner_id"] != user["id"]:
        raise HTTPException(status_code=404, detail="Monitor not found")
    result = await sentinel.run_monitor(monitor, actor=user["email"])
    if not result.get("ok"):
        raise HTTPException(status_code=400, detail=result.get("error") or "Run failed")
    return result


@app.post("/api/monitors/{monitor_id}/toggle")
async def toggle_monitor(monitor_id: str, user: dict = Depends(auth.require_user)):
    monitor = store.get_monitor(monitor_id)
    if not monitor or monitor["owner_id"] != user["id"]:
        raise HTTPException(status_code=404, detail="Monitor not found")
    enabled = not bool(monitor["enabled"])
    store.set_monitor_enabled(monitor_id, user["id"], enabled)
    store.audit(user["email"], "monitor_toggled", target=monitor["host"],
                detail="enabled" if enabled else "paused")
    return {"ok": True, "enabled": enabled}


@app.delete("/api/monitors/{monitor_id}")
async def remove_monitor(monitor_id: str, user: dict = Depends(auth.require_user)):
    monitor = store.get_monitor(monitor_id)
    if not monitor or monitor["owner_id"] != user["id"]:
        raise HTTPException(status_code=404, detail="Monitor not found")
    if not store.delete_monitor(monitor_id, user["id"]):
        raise HTTPException(status_code=404, detail="Monitor not found")
    store.audit(user["email"], "monitor_deleted", target=monitor["host"])
    return {"ok": True}


@app.get("/api/monitors/{monitor_id}/runs")
async def monitor_history(monitor_id: str, limit: int = 20,
                          user: dict = Depends(auth.require_user)):
    monitor = store.get_monitor(monitor_id)
    if not monitor or monitor["owner_id"] != user["id"]:
        raise HTTPException(status_code=404, detail="Monitor not found")
    return {"runs": store.monitor_runs(monitor_id, max(1, min(limit, 100)))}


@app.get("/api/alerts")
async def alerts(limit: int = 50, since: float = 0.0, only_open: bool = False,
                 user: dict = Depends(auth.require_user)):
    items = store.list_alerts(user["id"], max(1, min(limit, 200)), since, only_open)
    return {"alerts": items, "server_time": time.time()}


@app.post("/api/alerts/{alert_id}/ack")
async def acknowledge(alert_id: str, user: dict = Depends(auth.require_user)):
    if not store.acknowledge_alert(alert_id, user["id"]):
        raise HTTPException(status_code=404, detail="Alert not found")
    return {"ok": True}


@app.post("/api/sentinel/tick")
async def sentinel_tick(request: Request):
    """Run due monitors. Called by the scheduled workflow, never by a browser.

    Guarded by a shared secret so the console cannot be turned into an open scanner.
    """
    if not CRON_SECRET:
        raise HTTPException(
            status_code=503,
            detail="Monitoring schedule is not configured: set MANTIS_CRON_SECRET.",
        )
    supplied = request.headers.get("x-mantis-cron") or ""
    if not hmac.compare_digest(supplied, CRON_SECRET):
        raise HTTPException(status_code=401, detail="Invalid scheduler credentials.")
    result = await sentinel.tick(limit=5)
    store.audit("scheduler", "sentinel_tick", detail=json.dumps(
        {k: v for k, v in result.items() if k != "monitors"}))
    return result


app.mount("/static", StaticFiles(directory=STATIC), name="static")


@app.exception_handler(404)
async def not_found(request: Request, exc):
    """API callers get JSON; browsers get a real 404 page with a way out.

    This used to redirect to the landing page, which hid broken links instead of
    surfacing them.
    """
    if request.url.path.startswith("/api/"):
        return JSONResponse({"detail": "Not found"}, status_code=404)
    return FileResponse(STATIC / "404.html", status_code=404, headers={"Cache-Control": "no-store"})
