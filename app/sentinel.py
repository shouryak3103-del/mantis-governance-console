"""Sentinel: continuous monitoring, regression detection and real-time alerting.

The console could assess a company once. Sentinel keeps watching it: every monitor
re-runs the same evidence collection on a cadence, diffs the result against the
previous run, and raises an alert the moment something serious changes.

Three ideas carry the module:

- **Drift, not a fresh report.** A scan says "here is your posture". A diff says
  "your TLS certificate expires in 6 days and you lost your CSP" - which is the part
  someone can act on today.
- **Serious means serious.** Only new high/critical findings, a grade drop, a risk
  jump, or a certificate about to lapse raise an alert. Everything else updates the
  monitor silently so the feed stays worth reading.
- **Reach the company.** Alerts are pushed to a per-monitor webhook (signed, so the
  receiver can verify it came from us) and by email when an address is set.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import time
from datetime import datetime, timezone

import httpx

from . import store
from .config import (
    ALERT_FROM,
    RESEND_API_KEY,
    SESSION_SECRET,
    USER_AGENT,
)
from .scanners import engine, net

SERIOUS = ("critical", "high")
SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# A grade slip of at least this many letters is worth an alert (A->B is noise, A->D is not).
GRADE_ORDER = "ABCDF"
CERT_WARN_DAYS = 14
CERT_CRITICAL_DAYS = 7
RISK_JUMP = 15.0


def _findings(payload: dict) -> dict[str, dict]:
    evidence = payload.get("evidence") or {}
    return {f.get("id", ""): f for f in (evidence.get("findings") or []) if f.get("id")}


def _grade_index(grade: str) -> int:
    return GRADE_ORDER.find(grade) if grade in GRADE_ORDER else -1


def diff(previous: dict | None, current: dict) -> dict:
    """Compare two scan payloads and describe what changed.

    ``previous`` is None on a monitor's first run, in which case everything in the
    current scan is treated as an observation rather than a regression: a first
    baseline should not page anyone.
    """
    now_map = _findings(current)
    before_map = _findings(previous) if previous else {}

    new_ids = [fid for fid in now_map if fid not in before_map]
    resolved_ids = [fid for fid in before_map if fid not in now_map]
    persisting = [fid for fid in now_map if fid in before_map]

    escalated: list[str] = []
    for fid in persisting:
        was = SEVERITY_RANK.get(before_map[fid].get("severity", "info"), 4)
        is_now = SEVERITY_RANK.get(now_map[fid].get("severity", "info"), 4)
        if is_now < was:
            escalated.append(fid)

    now_scores = current.get("scores") or {}
    before_scores = (previous or {}).get("scores") or {}
    risk_now = float(now_scores.get("risk_score", 0) or 0)
    risk_before = float(before_scores.get("risk_score", 0) or 0)

    return {
        "first_run": previous is None,
        "new": [now_map[fid] for fid in sorted(
            new_ids, key=lambda f: SEVERITY_RANK.get(now_map[f].get("severity", "info"), 4)
        )],
        "resolved": [before_map[fid] for fid in sorted(
            resolved_ids, key=lambda f: SEVERITY_RANK.get(before_map[f].get("severity", "info"), 4)
        )],
        "escalated": [now_map[fid] for fid in escalated],
        "persisting_count": len(persisting),
        "grade_before": (before_scores.get("grade") or "") if previous else "",
        "grade_now": now_scores.get("grade") or "",
        "risk_before": risk_before,
        "risk_now": risk_now,
        "risk_delta": round(risk_now - risk_before, 1) if previous else 0.0,
        "counts_now": now_scores.get("counts") or {},
        "cert_days": ((current.get("evidence") or {}).get("tls") or {}).get("days_remaining"),
        "at": datetime.now(timezone.utc).isoformat(),
    }


def alert_candidates(monitor: dict, drift: dict, current: dict) -> list[dict]:
    """Decide what deserves a human's attention. Order is most severe first."""
    out: list[dict] = []
    host = monitor["host"]
    first = drift.get("first_run")

    # Baseline established: record it, do not page anyone.
    if first:
        counts = drift.get("counts_now") or {}
        out.append({
            "severity": "info",
            "kind": "baseline",
            "title": f"Monitoring started for {host}",
            "detail": (
                f"Baseline captured: grade {drift.get('grade_now')}, risk "
                f"{drift.get('risk_now')}, {counts.get('critical', 0)} critical and "
                f"{counts.get('high', 0)} high findings. Future runs are compared against this."
            ),
            "dedupe": f"{monitor['id']}:baseline",
        })
        return out

    # 1. New serious findings.
    for finding in drift.get("new", []):
        severity = finding.get("severity", "info")
        if severity not in SERIOUS:
            continue
        out.append({
            "severity": severity,
            "kind": "new_finding",
            "title": f"{severity.upper()}: {finding.get('title', 'New finding')}",
            "detail": (
                f"{finding.get('evidence', '')}\n\nImpact: {finding.get('impact', '')}\n\n"
                f"Fix: {finding.get('remediation', '')}"
            ).strip(),
            "dedupe": f"{monitor['id']}:finding:{finding.get('id')}",
        })

    # 2. Something that was already open got worse.
    for finding in drift.get("escalated", []):
        out.append({
            "severity": finding.get("severity", "high"),
            "kind": "escalated",
            "title": f"Worsened: {finding.get('title', 'Finding')}",
            "detail": f"Severity increased on {host}. {finding.get('evidence', '')}".strip(),
            "dedupe": f"{monitor['id']}:escalated:{finding.get('id')}",
        })

    # 3. Confirmed subdomain takeover is an emergency, even if it was in the baseline.
    evidence = current.get("evidence") or {}
    for item in ((evidence.get("deep") or {}).get("takeover") or []):
        if not item.get("confirmed"):
            continue
        out.append({
            "severity": "critical",
            "kind": "takeover",
            "title": f"Subdomain takeover live on {item.get('subdomain')}",
            "detail": (
                f"{item.get('subdomain')} points at {item.get('cname')} and the provider is "
                f"serving an unclaimed-resource page. Anyone can claim it and serve content "
                f"as your brand. {item.get('evidence', '')}"
            ),
            "dedupe": f"{monitor['id']}:takeover:{item.get('subdomain')}",
        })

    # 4. Certificate about to lapse - the classic self-inflicted outage.
    days = drift.get("cert_days")
    if isinstance(days, int):
        if days <= CERT_CRITICAL_DAYS:
            out.append({
                "severity": "critical",
                "kind": "cert_expiry",
                "title": f"TLS certificate expires in {days} day(s)",
                "detail": (
                    f"The certificate for {host} expires in {days} day(s). Renewal failure "
                    f"takes the site down and breaks every integration that verifies TLS."
                ),
                "dedupe": f"{monitor['id']}:cert:{days // 7}",
            })
        elif days <= CERT_WARN_DAYS:
            out.append({
                "severity": "high",
                "kind": "cert_expiry",
                "title": f"TLS certificate expires in {days} days",
                "detail": f"Renew the certificate for {host} before it lapses.",
                "dedupe": f"{monitor['id']}:cert:{days // 7}",
            })

    # 5. Posture slipped.
    before, now = drift.get("grade_before"), drift.get("grade_now")
    if before and now and _grade_index(now) > _grade_index(before):
        out.append({
            "severity": "high" if _grade_index(now) - _grade_index(before) >= 2 else "medium",
            "kind": "grade_drop",
            "title": f"Posture grade dropped {before} to {now}",
            "detail": f"Overall grade for {host} fell from {before} to {now}.",
            "dedupe": f"{monitor['id']}:grade:{before}->{now}",
        })

    delta = drift.get("risk_delta") or 0
    if delta >= RISK_JUMP:
        out.append({
            "severity": "high" if delta >= 2 * RISK_JUMP else "medium",
            "kind": "risk_jump",
            "title": f"Risk score rose {delta:+.0f} points",
            "detail": (
                f"Risk for {host} moved from {drift.get('risk_before')} to "
                f"{drift.get('risk_now')} since the previous check."
            ),
            "dedupe": f"{monitor['id']}:risk:{int(drift.get('risk_now', 0))}",
        })

    return out


def _signature(body: bytes) -> str:
    """HMAC so a receiver can prove the alert came from this instance."""
    return "sha256=" + hmac.new(SESSION_SECRET.encode(), body, hashlib.sha256).hexdigest()


async def _post_webhook(url: str, payload: dict) -> tuple[bool, str]:
    body = json.dumps(payload, default=str).encode()
    headers = {
        "Content-Type": "application/json",
        "User-Agent": USER_AGENT,
        "X-Mantis-Signature": _signature(body),
        "X-Mantis-Event": "sentinel.alert",
    }
    try:
        async with httpx.AsyncClient(timeout=12.0, follow_redirects=False) as client:
            resp = await client.post(url, content=body, headers=headers)
        if 200 <= resp.status_code < 300:
            return True, f"HTTP {resp.status_code}"
        return False, f"HTTP {resp.status_code}"
    except Exception as exc:  # noqa: BLE001
        return False, f"{type(exc).__name__}: {exc}"


async def _send_email(to: str, alert: dict, monitor: dict) -> tuple[bool, str]:
    if not RESEND_API_KEY:
        return False, "no RESEND_API_KEY configured"
    html = (
        f"<h2 style='font-family:system-ui'>{alert['title']}</h2>"
        f"<p style='font-family:system-ui;color:#555'>Target: <b>{monitor['host']}</b>"
        f" &middot; severity: <b>{alert['severity']}</b></p>"
        f"<pre style='font-family:ui-monospace,monospace;white-space:pre-wrap'>{alert['detail']}</pre>"
        f"<p style='font-family:system-ui;color:#888;font-size:12px'>"
        f"Sent by MANTIS Sentinel. Review and acknowledge in the console.</p>"
    )
    payload = {
        "from": ALERT_FROM,
        "to": [to],
        "subject": f"[MANTIS {alert['severity'].upper()}] {alert['title']}",
        "html": html,
    }
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.post(
                "https://api.resend.com/emails",
                json=payload,
                headers={"Authorization": f"Bearer {RESEND_API_KEY}"},
            )
        if 200 <= resp.status_code < 300:
            return True, f"HTTP {resp.status_code}"
        return False, f"HTTP {resp.status_code}: {resp.text[:200]}"
    except Exception as exc:  # noqa: BLE001
        return False, f"{type(exc).__name__}: {exc}"


async def deliver(alert: dict, monitor: dict) -> None:
    """Push one alert to every channel the monitor configured, and record what happened."""
    channels: list[str] = []
    errors: list[str] = []

    if monitor.get("webhook_url"):
        ok, detail = await _post_webhook(monitor["webhook_url"], {
            "event": "sentinel.alert",
            "alert": {k: alert[k] for k in (
                "id", "severity", "kind", "title", "detail", "created_at", "host")},
            "monitor": {k: monitor.get(k) for k in ("id", "host", "company", "cadence_minutes")},
        })
        if ok:
            channels.append("webhook")
        else:
            errors.append(f"webhook: {detail}")

    if monitor.get("alert_email"):
        ok, detail = await _send_email(monitor["alert_email"], alert, monitor)
        if ok:
            channels.append("email")
        else:
            errors.append(f"email: {detail}")

    if channels:
        store.mark_alert_delivery(alert["id"], "+".join(channels))
    elif errors:
        store.mark_alert_delivery(alert["id"], "failed", "; ".join(errors))
    else:
        store.mark_alert_delivery(alert["id"], "in_app")


async def run_monitor(monitor: dict, actor: str = "sentinel") -> dict:
    """Re-assess one monitored target, diff it, raise alerts, deliver them."""
    host = monitor["host"]
    try:
        await net.ensure_public_host(host)
    except net.TargetNotAllowed as exc:
        store.audit(actor, "monitor_blocked", target=host, detail=str(exc)[:300])
        return {"ok": False, "error": str(exc)}

    try:
        evidence = await engine.scan(host)
    except Exception as exc:  # noqa: BLE001 - a failed run must not kill the scheduler
        store.audit(actor, "monitor_error", target=host, detail=f"{type(exc).__name__}: {exc}"[:400])
        store.record_run(monitor["id"], monitor.get("last_grade", ""), monitor.get("last_risk", 0),
                         0, {"error": f"{type(exc).__name__}: {exc}"}, {},
                         time.time() + int(monitor["cadence_minutes"]) * 60)
        return {"ok": False, "error": str(exc)}

    payload = {
        "host": host,
        "company": monitor.get("company", ""),
        "created_at": time.time(),
        "evidence": evidence.to_dict(),
        "scores": evidence.scores,
        "sentinel": True,
    }
    previous = store.last_run(monitor["id"])
    drift = diff(previous.get("payload") if previous else None, payload)

    next_run = time.time() + int(monitor["cadence_minutes"]) * 60
    run_id = store.record_run(
        monitor["id"], evidence.scores.get("grade", ""),
        float(evidence.scores.get("risk_score", 0) or 0),
        len(evidence.findings), drift, payload, next_run,
    )

    raised: list[dict] = []
    for candidate in alert_candidates(monitor, drift, payload):
        alert = store.add_alert(
            monitor, candidate["severity"], candidate["kind"],
            candidate["title"], candidate["detail"], candidate["dedupe"],
        )
        if alert:
            raised.append(alert)

    # Deliver concurrently; a slow webhook must not hold the scheduler.
    if raised:
        await asyncio.gather(*(deliver(a, monitor) for a in raised), return_exceptions=True)

    serious = [a for a in raised if a["severity"] in SERIOUS]
    store.audit(
        actor, "monitor_run", target=host,
        detail=(f"run={run_id} grade={evidence.scores.get('grade')} "
                f"risk={evidence.scores.get('risk_score')} new={len(drift['new'])} "
                f"alerts={len(raised)} serious={len(serious)}"),
    )
    return {
        "ok": True,
        "monitor_id": monitor["id"],
        "run_id": run_id,
        "grade": evidence.scores.get("grade"),
        "risk": evidence.scores.get("risk_score"),
        "drift": drift,
        "alerts": raised,
        "next_run_at": next_run,
    }


async def tick(limit: int = 5) -> dict:
    """Run every monitor that is due. Called by the scheduled workflow."""
    due = store.due_monitors(limit=limit)
    if not due:
        return {"ran": 0, "monitors": []}
    results = []
    for monitor in due:
        results.append(await run_monitor(monitor))
    return {
        "ran": len(results),
        "ok": sum(1 for r in results if r.get("ok")),
        "alerts": sum(len(r.get("alerts") or []) for r in results),
        "monitors": [
            {"id": r.get("monitor_id"), "ok": r.get("ok"), "grade": r.get("grade"),
             "error": r.get("error")}
            for r in results
        ],
    }
