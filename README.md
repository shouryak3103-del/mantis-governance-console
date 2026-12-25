# MANTIS — AI Governance, Safeguarding & Cyber Defence

MANTIS assesses the public AI and web surface of an organisation, then puts the evidence in front of a
multi-model council. Five models each run five specialist passes, independent peer reviewers audit the
council, a safeguard agent stress-tests the result, and a chief officer produces one decision-grade verdict.

It is a working tool, not a mock-up: the findings come from real DNS, TLS, HTTP, email-authentication,
exposure and CVE checks executed against the live target.

---

## Quick start

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt

cat > .env <<'EOF'
GEMINI_API_KEY=your-gemini-key
OPENROUTER_API_KEY=your-openrouter-key
GROQ_API_KEY=your-groq-key        # optional: adds a second independent provider
MANTIS_SEED_DEMO=0                # disable the public demo login on real deployments
EOF

./run.sh            # http://localhost:8000, foreground
./supervise.sh      # supervised: 12000 + 12001, restarts on crash
```

**Downloading the source.** Signed in: Settings → Source bundle, or `GET /api/bundle`.
Without an account: `GET /dl/<token>`, where the token is printed at startup
(`[bundle] shareable download: /dl/...`) and derived from `data/.session_secret` — unguessable,
stable across restarts, and revoked by rotating that secret. Both routes rebuild the archive
from disk on every request, so a download can never be older than the running code.

For anything a real user opens, run the supervisor detached — a plain `./run.sh` dies with the
terminal session that started it, and the proxy then answers 502 with an empty log:

```bash
setsid nohup ./supervise.sh >> /workspace/mantis.log 2>&1 < /dev/null &
```

`run.sh` uses `./.venv` when it exists and refuses to start with a clear message if the
dependencies are missing, rather than failing later with a stack trace. Install into the
project venv, not into a global site-packages you may lose on container restart.

Open `http://localhost:8000` and create an account. The first sign-in plays the animated
walkthrough hands-free (skip with the button or `esc`) and then drops you in the console; it never
replays on later sign-ins. Replay it any time from Settings or `⌘K` → "Replay the walkthrough". The animated
walkthrough lives at `/tutorial` (six steps, keyboard navigable, pauses on hover).

The seeded demo login (`demo@mantis.dev` / `mantis-demo`) exists for local evaluation only. It is
created at startup unless `MANTIS_SEED_DEMO=0`; the server prints a warning when it does. Delete the
account or disable seeding before exposing the instance.

Run the tests:

```bash
python3 -m pytest tests/ -q
```

---

## How an assessment works

1. **Authorisation gate.** The UI requires an explicit attestation. The API rejects requests without it,
   and refuses protected domains (government, military, public infrastructure) before any packet is sent.
   Targets that resolve into private, loopback, link-local or shared address space are also refused, and
   every redirect hop is re-checked, so the scanner cannot be aimed at internal infrastructure.
   The attestation is written to an append-only audit log.
2. **Deterministic evidence collection** (`app/scanners/`):
   - DNS: A, AAAA, MX, NS, TXT, CNAME, null-MX handling
   - TLS: protocol, cipher, issuer, validity window, key type/size, self-signed detection
   - HTTP: status, redirects, server banners, cookies, CORS behaviour, allowed methods
   - Security headers: graded presence plus CSP weakness detection
   - Email authentication: SPF (including permissive qualifiers), DMARC policy, DKIM selectors with a
     non-empty public key
   - Exposure: read-only probes for `.git`, `.env`, backups, dumps, actuator endpoints
   - Leaked credentials: pattern scan of the page and up to eight public JS bundles (OpenAI, Anthropic,
     OpenRouter, Google, Hugging Face, AWS, GitHub, Stripe, Slack, private keys, …)
   - Supply chain: OSV.dev lookups for dependency versions found in a public `package.json`
3. **Council** (`app/council.py`): 5 models × 5 lenses
   (governance, privacy, application security, infrastructure, supply chain). Each model consolidates its
   own five passes into a single review.
4. **Peer review**: separate reviewer agents score rigour, evidence use and actionability, and list
   disagreements and missed risks.
5. **Safeguard agent**: adversarial quality control — unsupported claims, unsafe advice, prompt-injection
   risk in scanned content — plus the runtime guardrails to deploy.
6. **Synthesis**: a chief officer produces the risk score, executive summary, ranked remediation plan and
   compliance matrix (EU AI Act, NIST AI RMF, ISO/IEC 42001, OWASP).

Everything streams to the browser over SSE as it happens.

---

## Provider behaviour (read this)

MANTIS is provider-agnostic and resolves its roster from what is actually reachable at run time.
Each provider is independent: Gemini direct, OpenRouter, and Groq. Health is probed server-side and
reported honestly — `reachable`, `quota-limited`, or `no key` — in Settings and the top bar. There is
no silent fallback that makes a dead provider look alive.

- **Gemini direct** (`GEMINI_API_KEY`): works out of the box. The free tier is rate limited per model,
  so MANTIS paces requests per model, honours server `retry in` hints, and learns a per-model cooldown.
- **OpenRouter** (`OPENROUTER_API_KEY`): the frontier council (Claude, GPT, Gemini 4, Grok, Kimi) activates
  automatically **when the account has purchased credits**. MANTIS checks `/api/v1/credits`, not the key's
  spending limit, so a key with a $1000 limit but $0 purchased credit is correctly reported as unavailable.
  Add credits and the frontier council seats itself with no code change.
- **Groq** (`GROQ_API_KEY`): the third independent provider. `GROQ_MODELS` lists only IDs the key
  actually serves — currently GPT-OSS 120B, Qwen 3.8 27B and GPT-OSS 20B — and the catalogue is probed
  against `/models` at runtime, so retired IDs surface as honest rejections rather than empty seats.
  GPT-OSS are reasoning models: they spend reasoning tokens before emitting JSON, so give them headroom
  on `max_tokens`. Groq keeps the panel multi-vendor when Gemini's free tier is exhausted and
  OpenRouter has no credit.
- If a model is unavailable, the council is filled from the remaining candidates. If it cannot be filled,
  MANTIS says so — it never invents a review. Coverage is reported in the verdict (`models_reviewed`,
  `lens_passes_ok`, rejected models with reasons).

The UI shows live provider status in the top bar and lists every rejected model with its reason.

---

## Design notes

- **No fabricated AI output.** Every LLM call is schema-validated. On parse or provider failure the stage is
  marked failed, the deterministic findings stand on their own, and the verdict is flagged `degraded`.
- **SSRF containment.** `net.ensure_public_host` resolves the target and rejects anything that is not
  globally routable before the first packet; `fetch_http` repeats the check on each redirect hop, and
  exposure probes do not follow redirects at all. Third-party script assets are only fetched when the host
  is the target or a real subdomain of it.
- **Own posture.** The console sends the headers it grades others on: CSP (self-only scripts, inline
  styles allowed), `X-Content-Type-Options`, `X-Frame-Options: DENY`, `Referrer-Policy`,
  `Permissions-Policy`, and HSTS over TLS.
- **Prompt-injection defence.** Scanned page content is wrapped in an evidence block and explicitly labelled
  untrusted in every system prompt; the safeguard agent reports injection attempts.
- **Secrets never reach the browser.** Provider keys are read server-side only. Leaked credentials found in
  a target are masked (`sk-pro…abcd (48 chars)`) before they are stored or displayed.
- **Accounts and audit.** Sessions are signed cookies. Every authorisation attestation, scan start,
  completion and sign-out is written to an append-only audit log that is readable in the console and is
  never edited by the application.
- **UI**: hand-written CSS design system on an editorial grid, a projected-3D hero (canvas, no
  dependencies), custom SVG logo, canvas risk gauge, radar and severity meters, pointer-reactive
  tilt on cards. Motion respects `prefers-reduced-motion`, and the layout holds from 360 px upward.
- **Corroboration is computed, not claimed.** Findings from different models are clustered by normalised
  title, so the same issue worded two ways counts once with a support count of 2/5 rather than twice at
  1/5. A single-model panel reports no agreement score instead of a meaningless 100%.
- **Motion with intent.** One easing curve and one rise gesture across page entry, cards, rows and
  toasts; counters animate, lists stagger, skeletons cover every fetch, and all of it collapses to
  nothing under `prefers-reduced-motion`.
- **First-run walkthrough.** `users.tutorial_seen` (migrated automatically) decides whether a sign-in
  lands on `/tutorial?welcome=1` or `/app`. The walkthrough autoplays, shows a progress ring, and ends
  in the console.
- **⌘K palette.** Jump to any page, replay the walkthrough or sign out without touching the mouse.
- **Real 404s.** Unknown paths return a branded 404 page with a `404` status and links back into the
  app; unknown `/api/` paths return JSON. Unknown paths used to redirect silently to the landing page,
  which hid broken links. A test crawls every page, collects every `/static/` reference and asserts each
  one returns 200.
- **No dead ends.** Filtering, sorting, exporting, re-running and deep links (`/app/verdict?id=…`) all
  work; a missing or foreign scan id renders an explicit not-found state rather than an empty page.

## Layout

```
app/
  main.py          FastAPI app: auth, SSE scan endpoint, reports, audit, settings
  council.py       council orchestration, peer review, safeguard, synthesis
  providers.py     Gemini, OpenRouter and Groq clients, pacing, health probes
  schemas.py       validated model output schemas
  store.py         SQLite persistence + append-only audit log
  scanners/        net.py, exposure.py, cves.py, engine.py
  static/          index.html, tutorial.html, app/*.html, css/mantis.css, js/*, img/logo.svg
tests/             137 tests: auth, input handling, SSRF guard, findings, scoring, corroboration
                   clustering, council stage failures, provider caching and degradation, API contract
```

## Scope and ethics

MANTIS is for assessing assets you own or are authorised to test. It performs read-only checks, sends no
exploit payloads, refuses protected domains, and logs every authorised assessment. Running it against
systems you do not control may be unlawful.
