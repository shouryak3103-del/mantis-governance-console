"""MANTIS configuration: env loading, provider rosters, council composition."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

APP_NAME = "MANTIS"
APP_TAGLINE = "AI governance and offensive security, in one instrument."


def _load_env() -> None:
    env_file = ROOT / ".env"
    if not env_file.exists():
        return
    for raw in env_file.read_text().splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key, value = key.strip(), value.strip().strip('"').strip("'")
        os.environ.setdefault(key, value)


_load_env()


@dataclass(frozen=True)
class ModelSpec:
    id: str
    provider: str  # "gemini" | "openrouter" | "groq"
    label: str
    family: str
    tier: str
    context: int = 0


# --- OpenRouter -------------------------------------------------------------------
# Free-tier models confirmed present in the live catalogue. They need a valid key but
# no purchased credit; the account-level cap is 50 free requests/day.
OPENROUTER_FREE: list[ModelSpec] = [
    ModelSpec("z-ai/glm-5.3:free", "openrouter", "GLM 5.3", "Z.ai", "free", 1_048_576),
    ModelSpec("nvidia/nemotron-3-ultra-550b-a55b:free", "openrouter", "Nemotron 3 Ultra", "NVIDIA", "free", 1_000_000),
    ModelSpec("prime-intellect/intellect-4:free", "openrouter", "Intellect 4", "Prime Intellect", "free", 1_048_576),
    ModelSpec("google/gemma-4-31b-it:free", "openrouter", "Gemma 4 31B", "Google", "free", 262_144),
    ModelSpec("google/gemma-4-26b-a4b-it:free", "openrouter", "Gemma 4 26B", "Google", "free", 262_144),
    ModelSpec("recursive/flint-v1.1:free", "openrouter", "Flint 1.1", "Recursive", "free", 262_144),
    ModelSpec("nvidia/nemotron-3.5-lightning:free", "openrouter", "Nemotron 3.5 Lightning", "NVIDIA", "free", 1_000_000),
]

# Paid frontier models. Seated automatically once the OpenRouter account holds credit.
OPENROUTER_PAID: list[ModelSpec] = [
    ModelSpec("anthropic/claude-opus-5.6", "openrouter", "Claude Opus 5.6", "Anthropic", "frontier", 1_000_000),
    ModelSpec("openai/gpt-5.5", "openrouter", "GPT-5.5", "OpenAI", "frontier", 1_050_000),
    ModelSpec("google/gemini-4-carbon", "openrouter", "Gemini 4 Carbon", "Google", "frontier", 1_048_576),
    ModelSpec("x-ai/grok-4.7", "openrouter", "Grok 4.7", "xAI", "frontier", 500_000),
    ModelSpec("moonshotai/kimi-k3.1-pro", "openrouter", "Kimi K3.1 Pro", "Moonshot", "frontier", 1_048_576),
]

# --- Groq -------------------------------------------------------------------------
# OpenAI-compatible endpoint. Needs GROQ_API_KEY; models are probed before seating.
# Only IDs the key actually serves. Groq rotates its catalogue, so this list is probed
# against /models at runtime; anything retired here shows up as a rejection, never a guess.
GROQ_MODELS: list[ModelSpec] = [
    ModelSpec("openai/gpt-oss-120b", "groq", "GPT-OSS 120B", "OpenAI", "flagship", 131_072),
    ModelSpec("qwen/qwen3.8-27b", "groq", "Qwen 3.8 27B", "Alibaba", "flagship", 131_072),
    ModelSpec("openai/gpt-oss-20b", "groq", "GPT-OSS 20B", "OpenAI", "fast", 131_072),
]

# --- Google Gemini (direct) -------------------------------------------------------
# Verified live against the configured key; free tier is per-model per-day.
GEMINI_MODELS: list[ModelSpec] = [
    ModelSpec("gemini-2.5-flash", "gemini", "Gemini 2.5 Flash", "Google", "flagship", 1_048_576),
    ModelSpec("gemini-3-flash-preview", "gemini", "Gemini 3 Flash", "Google", "flagship", 1_048_576),
    ModelSpec("gemini-3.5-flash-lite", "gemini", "Gemini 3.5 Flash Lite", "Google", "fast", 1_048_576),
    ModelSpec("gemini-3.1-flash-lite", "gemini", "Gemini 3.1 Flash Lite", "Google", "fast", 1_048_576),
    ModelSpec("gemini-2.5-flash-lite", "gemini", "Gemini 2.5 Flash Lite", "Google", "fast", 1_048_576),
    ModelSpec("gemini-flash-lite-latest", "gemini", "Gemini Flash Lite", "Google", "fast", 1_048_576),
]

PROVIDERS = ("openrouter", "groq", "gemini")

# Preference order per provider. The council interleaves these so a single provider
# outage cannot collapse the panel into near-duplicate opinions.
COUNCIL_ORDER: dict[str, list[ModelSpec]] = {
    "openrouter": OPENROUTER_FREE + OPENROUTER_PAID,
    "groq": GROQ_MODELS,
    "gemini": GEMINI_MODELS,
}

REVIEWER_ORDER: dict[str, list[ModelSpec]] = {
    "openrouter": OPENROUTER_PAID + OPENROUTER_FREE,
    "groq": GROQ_MODELS[1:],
    "gemini": GEMINI_MODELS[3:],
}

# The safeguard agent runs an independent adversarial pass over the final report.
SAFEGUARD_ORDER: list[ModelSpec] = [
    ModelSpec("gemini-3-flash-preview", "gemini", "Gemini 3 Flash", "Google", "flagship", 1_048_576),
    ModelSpec("gemini-2.5-flash", "gemini", "Gemini 2.5 Flash", "Google", "flagship", 1_048_576),
    ModelSpec("z-ai/glm-5.3:free", "openrouter", "GLM 5.3", "Z.ai", "free", 1_048_576),
]


@dataclass(frozen=True)
class Lens:
    key: str
    name: str
    focus: str
    frameworks: tuple[str, ...] = ()


LENSES: list[Lens] = [
    Lens(
        "governance",
        "AI Governance & Policy",
        "AI system inventory, model risk tiering, human oversight, accountability and documentation gaps.",
        ("EU AI Act", "NIST AI RMF", "ISO/IEC 42001"),
    ),
    Lens(
        "privacy",
        "Data Privacy & Safeguarding",
        "Personal data exposure, training-data provenance, prompt/response leakage, retention and consent.",
        ("GDPR", "CCPA", "NIST Privacy Framework"),
    ),
    Lens(
        "appsec",
        "Application Security",
        "Injection, authn/authz, prompt injection, insecure output handling, OWASP Top 10 and LLM Top 10.",
        ("OWASP Top 10", "OWASP LLM Top 10"),
    ),
    Lens(
        "infrastructure",
        "Infrastructure & Transport",
        "TLS posture, DNS and email authentication, security headers, exposed services and misconfiguration.",
        ("CIS Controls", "NIST SP 800-53"),
    ),
    Lens(
        "supplychain",
        "Supply Chain & Model Risk",
        "Dependency CVEs, third-party model provenance, leaked credentials, vendor and model concentration risk.",
        ("NIST SSDF", "ISO/IEC 27001", "SLSA"),
    ),
]

# Domains that must never be scanned: public infrastructure, regulators, and services
# where unsolicited probing would be harmful or illegal.
PROTECTED_DOMAINS = frozenset(
    {
        "google.com", "gmail.com", "microsoft.com", "apple.com", "amazon.com", "aws.amazon.com",
        "cloudflare.com", "github.com", "openai.com", "anthropic.com", "facebook.com", "meta.com",
        "x.com", "twitter.com", "linkedin.com", "wikipedia.org", "paypal.com", "stripe.com",
        "gov.uk", "usa.gov", "whitehouse.gov", "europa.eu", "un.org", "nato.int", "who.int",
        "nih.gov", "cdc.gov", "irs.gov", "hmrc.gov.uk", "bankofengland.co.uk", "fbi.gov",
        "openrouter.ai", "api.groq.com", "generativelanguage.googleapis.com", "localhost", "127.0.0.1",
    }
)

PROTECTED_TLDS = frozenset({"gov", "mil", "int"})

MAX_PASSES = 5
COUNCIL_SIZE = 5

# Assessment effort. "lean" (the default) asks each council model for one combined
# review covering every lens, then synthesises: about 5 model calls per assessment.
# "full" runs the original 5-lens x 5-model panel with peer review and a separate
# safeguard agent, which costs roughly 35 calls and burns free-tier quota fast.
COUNCIL_MODE = (os.environ.get("MANTIS_COUNCIL_MODE", "lean").strip().lower() or "lean")
LEAN_COUNCIL_SIZE = int(os.environ.get("MANTIS_COUNCIL_SIZE", "3"))
# In lean mode the safeguard pass is folded into synthesis unless explicitly enabled.
LEAN_SAFEGUARD = os.environ.get("MANTIS_LEAN_SAFEGUARD", "0").strip() not in ("0", "", "false", "False")

SCAN_TIMEOUT = float(os.environ.get("MANTIS_SCAN_TIMEOUT", "12"))
HTTP_TIMEOUT = float(os.environ.get("MANTIS_HTTP_TIMEOUT", "10"))
MAX_CONCURRENT_LLM = int(os.environ.get("MANTIS_MAX_CONCURRENT_LLM", "6"))
MIN_CALL_INTERVAL = float(os.environ.get("MANTIS_MIN_CALL_INTERVAL", "6.0"))
OPENROUTER_MIN_INTERVAL = float(os.environ.get("MANTIS_OPENROUTER_MIN_INTERVAL", "0.6"))
GROQ_MIN_INTERVAL = float(os.environ.get("MANTIS_GROQ_MIN_INTERVAL", "0.3"))
LLM_TIMEOUT = float(os.environ.get("MANTIS_LLM_TIMEOUT", "90"))
PROBE_TIMEOUT = float(os.environ.get("MANTIS_PROBE_TIMEOUT", "20"))
AVAILABILITY_TTL = 300.0
HEALTH_TTL = float(os.environ.get("MANTIS_HEALTH_TTL", "45"))
def _state_dir() -> Path:
    """Directory for writable runtime state (SQLite database, session secret).

    Prefers ``<project>/data`` for local runs. Serverless platforms such as Vercel
    mount the deployment read-only, so when that directory is not writable we fall
    back to a temp directory. ``MANTIS_DB`` overrides the database path outright.
    """
    preferred = ROOT / "data"
    try:
        preferred.mkdir(parents=True, exist_ok=True)
        probe = preferred / ".write-probe"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink()
        return preferred
    except OSError:
        fallback = Path(os.environ.get("TMPDIR", "/tmp")) / "mantis"
        fallback.mkdir(parents=True, exist_ok=True)
        return fallback


STATE_DIR = _state_dir()
DB_PATH = Path(os.environ.get("MANTIS_DB", str(STATE_DIR / "mantis.db")))
USER_AGENT = "MANTIS-Governance-Scanner/2.0 (+authorized-security-assessment)"

# Sessions
SESSION_COOKIE = "mantis_session"
SESSION_TTL = float(os.environ.get("MANTIS_SESSION_TTL", str(60 * 60 * 12)))
SESSION_SECRET = os.environ.get("MANTIS_SESSION_SECRET", "")
# --- Sentinel: continuous monitoring and alert delivery ---------------------------
# Shared secret the scheduled workflow presents to /api/sentinel/tick. Without it the
# endpoint refuses to run, so a stranger cannot use the app as a scan engine.
CRON_SECRET = os.environ.get("MANTIS_CRON_SECRET", "")
RESEND_API_KEY = os.environ.get("RESEND_API_KEY", "")
ALERT_FROM = os.environ.get("MANTIS_ALERT_FROM", "MANTIS Sentinel <onboarding@resend.dev>")
# Never let a monitor point the scanner at internal infrastructure or a protected host.
MONITOR_MIN_CADENCE = int(os.environ.get("MANTIS_MONITOR_MIN_CADENCE", "15"))

SEED_DEMO = os.environ.get("MANTIS_SEED_DEMO", "1").strip().lower() not in ("0", "false", "no", "off")
DEMO_EMAIL = "demo@mantis.dev"
DEMO_PASSWORD = "mantis-demo"
