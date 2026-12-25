# AGENTS.md

Repository memory for MANTIS. Read this before changing anything.

## What this is

FastAPI + vanilla-JS security/governance assessment tool. Real deterministic scanners run first,
then a multi-model LLM council (Gemini direct, OpenRouter, Groq) reviews the evidence. No frontend
build step and no frontend dependencies: the hero 3D is hand-projected on a `<canvas>`.

## Commands

```bash
./run.sh                                  # serve (PORT env, default 8000)
python3 -m pytest tests/ -q               # 79 tests, network stubbed
node --check app/static/js/verdict.js     # JS syntax gate (no bundler)
```

## Pages

| Route | File |
| --- | --- |
| `/` | `app/static/index.html` (marketing, projected-3D hero) |
| `/login`, `/signup` | `app/static/login.html` |
| `/app` | `app/static/app/index.html` (overview + scan form + feed) |
| `/app/scan` | `app/static/app/scan.html` |
| `/app/verdict` | `app/static/app/verdict.html` |
| `/app/history` | `app/static/app/history.html` |
| `/app/audit` | `app/static/app/audit.html` |
| `/app/settings` | `app/static/app/settings.html` |
| `/tutorial` | `app/static/tutorial.html` (animated, 6 steps) |

Shared surface: `app/static/css/mantis.css` (design system) and `app/static/js/shell.js`
(nav, provider pills, feed).

## Hard-won facts

- **Provider keys**: `GEMINI_API_KEY` works. `OPENROUTER_API_KEY` is valid but the account has
  `total_credits: 0`, so every paid model returns "Insufficient credits". Check
  `GET /api/v1/credits` (`total_credits`), **not** `/api/v1/key` (`limit_remaining` is the key's
  spending cap, not purchased credit — trusting it caused a false "available" state).
- **Provider honesty**: health probes return `{configured, available, reason}`. Never collapse that
  into a boolean for display; the UI renders the reason verbatim.
- **Gemini free tier** limits per model per minute *and* per day. Pacing is proactive
  (`MIN_CALL_INTERVAL`, 6s default) plus a learned per-model cooldown on 429. Do not lower the
  interval; it causes a 429 storm that makes a full council take 5+ minutes.
- **Gemini thinking** inflates latency ~4x. `thinkingBudget: 0` is sent for `gemini*` models, with a
  retry-without-config fallback because some models reject it with a generic 400.
- `gemini-3-flash-preview` and `gemini-2.5-flash-lite` exhaust their daily quota quickly under
  repeated test runs. Roster resolution degrades gracefully and reports rejected models — that is
  expected behaviour, not a bug.
- `gemma-4-31b-it` is ~30s per call; it was removed from `DIRECT_COUNCIL` on purpose.
- **SVG in the tutorial**: `class="v-mono"` / `v-label` set `fill` in CSS, which beats a presentation
  attribute. Colour one-off text with `style="fill:#…"`. Same for `stroke`. This silently rendered
  lime text black-on-black.
- **Static caching**: assets are referenced with `?v=N`. Bump `N` after editing CSS/JS or the browser
  serves stale files (this bit us once).

## Code invariants

- `ev.findings` is a **list of dicts** (`asdict`), not `Finding` objects. Helpers like
  `build_priorities` / `build_compliance` take dicts. This already caused one AttributeError.
- All LLM output is schema-validated (`app/schemas.py`). A failed stage must set
  `degraded`/`coverage` and emit an `error` event — never silently invent content.
- Scanned page content is untrusted: it is labelled as such in every system prompt.
- Every scan needs the authorisation attestation; the API rejects requests without it and refuses
  protected domains before any packet leaves. Attestation, completion and sign-out are audited.

## Gotchas

- `pkill -f "uvicorn app.main:app"` is the safe way to restart the server.
- Only one council test at a time. Two concurrent processes on the same key produce a rate-limit
  storm that looks like a code bug.
- `.split`/`.cols-*` grids need `align-items: start`, otherwise a short card stretches to match its
  tall neighbour and the border runs past the content.
- Dark surfaces (`.feed`) need their own `.faint`/`.small` colours; the paper palette is unreadable
  on them.

## Bug-hunt findings (session 3)

Fixed and covered by regression tests:

- **SSRF** — `is_public_ip` existed but was never called. `net.ensure_public_host()` now resolves the
  target and refuses anything not globally routable, before the first packet; `fetch_http` re-checks every
  redirect hop; `exposure.collect_exposure` no longer follows redirects; script assets are fetched only when
  `same_site(hostname, host)` holds (a plain `endswith` let `evil-example.com` pass for `example.com`).
  The API also pre-checks in `POST /api/scan` (400 + `scan_blocked` audit).
- **Health was uncached** — `/api/health` is called on every page view and probed OpenRouter + Groq each
  time. Now cached for `HEALTH_TTL` (default 45s, `MANTIS_HEALTH_TTL`).
- **Roster probing burned quota** — `LLM.resolve` probed all ~23 candidates per scan; it now probes in
  batches and stops once the panel is full.
- **`coverage` overwrite** — `run_council` reassigned `report.coverage`, discarding `safeguard_failed`.
  Now `.update()`.
- **Agreement semantics** — the scan feed printed the 0..1 fraction as `1%`; a one-model panel reported
  `100%`. `_consensus` returns `None` below two reviews; JS renders `Math.round(x*100)`.
- **Duplicate findings** — titles are clustered (`_title_tokens` + `_titles_match`) so the same issue
  worded two ways counts once with real support; worst severity wins.
- **Fallback gauge contradicted its headline** — `_fallback_verdict` now floors `risk_score` at
  `_RISK_FLOOR[overall_risk]`.
- **Cert decode race** — `_read_cert` wrote a fixed `/tmp/argus_cert.pem`; now a unique temp file,
  removed in `finally`.
- **`https_redirect`** was never set true. Fixed in `fetch_http`.
- **Own posture** — the app now sends CSP / nosniff / DENY / Referrer-Policy / Permissions-Policy and HSTS
  over TLS. Inline event handlers are absent, so `script-src 'self'` holds.
- **Demo account** — seeded only when `MANTIS_SEED_DEMO` is truthy, with a startup warning.
- **PBKDF2** — stored iteration counts are clamped (10k..5M) so a tampered row cannot stall logins.
- Trailing-slash app routes (`/app/history/`) now resolve instead of bouncing to the landing page.

Test count: 124 (`tests/test_council.py` covers the pipeline offline with stubbed models).

## Environment gotcha (session 4)

`pip install --user` writes to `~/.local`, which is **not** persisted when this workspace's container
restarts; only `/workspace` survives. After a restart the server died with `No module named uvicorn` and
the proxy answered 404 for every page — which looks exactly like broken routing.

- Install into `/workspace/project/.venv` and run `./run.sh` (it prefers `.venv/bin/python`).
- `run.sh` now fails fast with an actionable message if `uvicorn` is missing.
- If pages 404 again, first check `tail /tmp/mantis.log` and `curl -s -o /dev/null -w '%{http_code}' localhost:12000/api/health`
  before suspecting routes. A dead backend returns 404/502 for everything.

Also fixed: unknown paths now return a real 404 page (`app/static/404.html`) instead of a silent redirect
to the landing page, and `tests/test_api.py` crawls every page and asserts every referenced `/static/`
asset returns 200.

## UI pass (session 5)

Design rules the frontend now follows — keep them if you touch the CSS:

- One motion vocabulary: `--ease`, `--t-fast/mid/slow`, `rise-in` keyframes. New surfaces use `.enter`,
  `.enter-stagger` (children cascade, delays capped at 10) or `.rows-in` (table bodies). Do not invent
  new durations per component.
- `enterPage()` runs once per page from `mountShell()`; it is idempotent via `dataset.entered`.
- Loading states are skeletons (`skeleton.line/num/row`), never blank panels or spinners.
- `countUp()` skips animation under reduced motion, for non-finite targets, and for zero.
- Toasts go through the `.toasts` stack (max 4, auto-dismiss 3.8s, manual close).

Frontend bug found and fixed while testing: the command palette re-rendered the list on `mouseenter`,
which detached the node under the pointer and swallowed the click. Highlight changes now use
`syncActive()`, which toggles classes in place. Regression guard: `test_tutorial_page_has_first_run_hooks`
plus the asset crawl test.

First-run flow: `store._migrate()` adds `users.tutorial_seen` on boot (idempotent, tested against a
legacy schema). Sign-in/sign-up returns it, `auth.js` routes to `/tutorial?welcome=1` when false, and the
walkthrough POSTs `/api/auth/tutorial-seen` before entering the console.

## Provider credentials (session 6)

All three keys live in `.env` (never committed): `PORT=12000`, `OPENROUTER_API_KEY`, `GEMINI_API_KEY`,
`GROQ_API_KEY`. `PORT` is pinned because the public URL maps to 12000 — without it `run.sh` defaults to
8000 and the proxy returns 404/502 for every page.

Groq's catalogue rotates. `config.GROQ_MODELS` must only list IDs the key serves; verify with
`GET https://api.groq.com/openai/v1/models` before editing. The current key serves 11 models, of which
only three are useful for review work (GPT-OSS 120B, Qwen 3.8 27B, GPT-OSS 20B). The rest are audio
(whisper) or 512–4096-token classifiers. GPT-OSS models need large `max_tokens` — with a 40-token budget
they return `json_validation_failed` because reasoning tokens consume the budget first.

Live full-depth run verified end to end after wiring Groq: 5 seats (2 Groq, 2 Gemini, 1 OpenRouter),
50 passes, 5 reviews, verdict + ranked plan, saved scan `6b94cbceb3dc4361`. OpenRouter free seats and the
Gemini safeguard agent correctly reported quota/provider errors instead of inventing output.

## Serving / 502s (session 7)

`supervise.sh` owns the server now. It holds `/tmp/mantis-supervisor.lock` (flock, one instance only),
runs one `run.sh` per port in `MANTIS_PORTS` (default `12000 12001`) in a restart loop, and is meant to be
started as `setsid nohup ./supervise.sh >> /workspace/mantis.log 2>&1 &`. Both published hosts
(work-1 -> 12000, work-2 -> 12001) serve from the same process pair; if only 12000 listens, work-2
returns 502.

Root cause of the outage: the server was started as a plain background job of an interactive shell.
When that session was cleaned up the process died, nothing restarted it, and the proxy answered 502 with
an empty log — no traceback, which is the signature of a killed process rather than a crash. Verify with
`ss -ltn | grep 1200` and `pgrep -af uvicorn`, not by reading app logs alone.

`run.sh` gives an explicitly exported `PORT` precedence over `.env` (`PORT_OVERRIDE`), otherwise the
second instance silently retries the first instance's port forever with `address already in use`.

Sessions are stateless HMAC cookies signed with `data/.session_secret`, so restarts do not sign users
out — verified across a SIGKILL with the same cookie jar on both ports. The one caveat is first boot:
two processes racing on a missing `.session_secret` can clobber each other's secret, which invalidates
every issued cookie.

## Source download links (session 8)

`GET /api/bundle` requires a session; `GET /dl/<token>` does not. The token is
`hmac(sha256, session_secret, "mantis-bundle-download")[:32]`, so it is stable across restarts and
revocable by rotating `data/.session_secret`. Both build the zip from disk per request via
`app/bundle.py`, which excludes `data/`, `.env`, `.venv`, `__pycache__` and `*.pyc`.

Handing a user a bare `/api/bundle` URL looks broken to them: it returns 401 JSON in the browser,
not a download. Use `/dl/<token>` when the recipient is not signed in.

Verified: Chrome downloaded the archive from the public URL (59 files, valid zip); both published
hosts return 200 for the share link with no cookies.
