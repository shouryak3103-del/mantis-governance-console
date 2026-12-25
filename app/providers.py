"""LLM provider clients: Google Gemini, OpenRouter and Groq, with honest availability."""

from __future__ import annotations

import asyncio
import json
import os
import re
import time
from dataclasses import dataclass, field

import httpx

from .config import (
    AVAILABILITY_TTL,
    HEALTH_TTL,
    GROQ_MIN_INTERVAL,
    LLM_TIMEOUT,
    MAX_CONCURRENT_LLM,
    MIN_CALL_INTERVAL,
    OPENROUTER_MIN_INTERVAL,
    PROBE_TIMEOUT,
    ModelSpec,
)

GEMINI_BASE = "https://generativelanguage.googleapis.com/v1beta"
OPENROUTER_BASE = "https://openrouter.ai/api/v1"
GROQ_BASE = "https://api.groq.com/openai/v1"


class ProviderError(RuntimeError):
    """A provider call failed in a way the caller must surface, never paper over."""

    def __init__(self, message: str, *, status: int = 0, provider: str = "", model: str = "",
                 retryable: bool = False, retry_after: float = 0.0):
        super().__init__(message)
        self.status = status
        self.provider = provider
        self.model = model
        self.retryable = retryable
        self.retry_after = retry_after


@dataclass
class Completion:
    text: str
    model: str
    provider: str
    latency_ms: int
    prompt_tokens: int = 0
    completion_tokens: int = 0
    cost_usd: float = 0.0


@dataclass
class ProviderState:
    name: str
    configured: bool = False
    available: bool = False
    reason: str = ""
    checked_at: float = 0.0
    models: dict[str, bool] = field(default_factory=dict)


class LLM:
    """Routes a request to the right provider. One shared HTTP client, bounded concurrency."""

    def __init__(self) -> None:
        self._client: httpx.AsyncClient | None = None
        self._sem = asyncio.Semaphore(MAX_CONCURRENT_LLM)
        self._states: dict[str, ProviderState] = {
            "gemini": ProviderState("gemini", configured=bool(os.environ.get("GEMINI_API_KEY"))),
            "openrouter": ProviderState("openrouter", configured=bool(os.environ.get("OPENROUTER_API_KEY"))),
            "groq": ProviderState("groq", configured=bool(os.environ.get("GROQ_API_KEY"))),
        }
        self._model_cache: dict[str, tuple[bool, str, float]] = {}
        self._pace_locks: dict[str, asyncio.Lock] = {}
        self._last_call: dict[str, float] = {}
        self._cooldown: dict[str, float] = {}
        self._lock = asyncio.Lock()
        self._health_cache: tuple[float, dict] | None = None
        self._health_lock = asyncio.Lock()

    async def client(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            self._client = httpx.AsyncClient(
                timeout=httpx.Timeout(LLM_TIMEOUT, connect=15.0),
                headers={"User-Agent": "MANTIS/1.0"},
                limits=httpx.Limits(max_connections=24, max_keepalive_connections=12),
            )
        return self._client

    async def aclose(self) -> None:
        if self._client is not None and not self._client.is_closed:
            await self._client.aclose()

    # ---------------------------------------------------------------- providers
    @staticmethod
    def _gemini_payload(messages: list[dict], *, temperature: float, max_tokens: int, json_mode: bool,
                        thinking_budget: int | None = None) -> dict:
        system_parts, contents = [], []
        for msg in messages:
            role = msg.get("role", "user")
            text = msg.get("content", "")
            if role == "system":
                system_parts.append({"text": text})
            else:
                contents.append({"role": "model" if role == "assistant" else "user", "parts": [{"text": text}]})
        cfg: dict = {"temperature": temperature, "maxOutputTokens": max_tokens}
        if json_mode:
            cfg["responseMimeType"] = "application/json"
        if thinking_budget is not None:
            cfg["thinkingConfig"] = {"thinkingBudget": thinking_budget}
        payload: dict = {"contents": contents, "generationConfig": cfg}
        if system_parts:
            payload["systemInstruction"] = {"parts": system_parts}
        return payload

    async def _call_gemini(self, spec: ModelSpec, messages, *, temperature, max_tokens, json_mode) -> Completion:
        key = os.environ.get("GEMINI_API_KEY", "")
        if not key:
            raise ProviderError("GEMINI_API_KEY is not configured", provider="gemini", model=spec.id)
        client = await self.client()
        url = f"{GEMINI_BASE}/models/{spec.id}:generateContent"
        # Reasoning budget is wasted latency for structured extraction, so it is
        # disabled where the model supports it; unsupported models are retried plain.
        budget = 0 if spec.id.startswith("gemini") else None
        for attempt in range(2):
            body = self._gemini_payload(messages, temperature=temperature, max_tokens=max_tokens,
                                        json_mode=json_mode, thinking_budget=budget)
            started = time.monotonic()
            resp = await client.post(url, json=body, headers={"x-goog-api-key": key, "Content-Type": "application/json"})
            latency = int((time.monotonic() - started) * 1000)
            if resp.status_code == 400 and budget is not None:
                budget = None
                continue
            break
        if resp.status_code != 200:
            detail, retryable, retry_after = _gemini_error(resp)
            raise ProviderError(detail, status=resp.status_code, provider="gemini", model=spec.id,
                                retryable=retryable, retry_after=retry_after)
        data = resp.json()
        candidates = data.get("candidates") or []
        if not candidates:
            blocked = (data.get("promptFeedback") or {}).get("blockReason", "no candidates returned")
            raise ProviderError(f"Gemini returned no content ({blocked})", provider="gemini", model=spec.id)
        cand = candidates[0]
        parts = (cand.get("content") or {}).get("parts") or []
        text = "".join(p.get("text", "") for p in parts if not p.get("thought"))
        usage = data.get("usageMetadata") or {}
        finish = cand.get("finishReason", "")
        if not text.strip() and finish == "MAX_TOKENS":
            raise ProviderError("Model hit the token ceiling before producing content", provider="gemini", model=spec.id, retryable=True)
        return Completion(
            text=text,
            model=spec.id,
            provider="gemini",
            latency_ms=latency,
            prompt_tokens=int(usage.get("promptTokenCount") or 0),
            completion_tokens=int(usage.get("candidatesTokenCount") or 0),
        )

    async def _call_openrouter(self, spec: ModelSpec, messages, *, temperature, max_tokens, json_mode) -> Completion:
        key = os.environ.get("OPENROUTER_API_KEY", "")
        if not key:
            raise ProviderError("OPENROUTER_API_KEY is not configured", provider="openrouter", model=spec.id)
        client = await self.client()
        payload: dict = {"model": spec.id, "messages": messages, "temperature": temperature, "max_tokens": max_tokens}
        if json_mode:
            payload["response_format"] = {"type": "json_object"}
        started = time.monotonic()
        resp = await client.post(
            f"{OPENROUTER_BASE}/chat/completions",
            json=payload,
            headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json",
                     "HTTP-Referer": "https://mantis.local", "X-Title": "MANTIS"},
        )
        latency = int((time.monotonic() - started) * 1000)
        if resp.status_code != 200:
            detail, retryable, retry_after = _openrouter_error(resp)
            raise ProviderError(detail, status=resp.status_code, provider="openrouter", model=spec.id,
                                retryable=retryable, retry_after=retry_after)
        data = resp.json()
        choices = data.get("choices") or []
        if not choices:
            raise ProviderError("OpenRouter returned no choices", provider="openrouter", model=spec.id)
        msg = choices[0].get("message") or {}
        text = msg.get("content") or ""
        if isinstance(text, list):
            text = "".join(p.get("text", "") for p in text if isinstance(p, dict))
        usage = data.get("usage") or {}
        return Completion(
            text=text,
            model=spec.id,
            provider="openrouter",
            latency_ms=latency,
            prompt_tokens=int(usage.get("prompt_tokens") or 0),
            completion_tokens=int(usage.get("completion_tokens") or 0),
            cost_usd=float(usage.get("cost") or 0.0),
        )

    async def _call_groq(self, spec: ModelSpec, messages, *, temperature, max_tokens, json_mode) -> Completion:
        key = os.environ.get("GROQ_API_KEY", "")
        if not key:
            raise ProviderError("GROQ_API_KEY is not configured", provider="groq", model=spec.id)
        client = await self.client()
        payload: dict = {"model": spec.id, "messages": messages, "temperature": temperature, "max_tokens": max_tokens}
        if json_mode:
            payload["response_format"] = {"type": "json_object"}
        started = time.monotonic()
        resp = await client.post(
            f"{GROQ_BASE}/chat/completions",
            json=payload,
            headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
        )
        latency = int((time.monotonic() - started) * 1000)
        if resp.status_code != 200:
            detail, retryable, retry_after = _groq_error(resp)
            raise ProviderError(detail, status=resp.status_code, provider="groq", model=spec.id,
                                retryable=retryable, retry_after=retry_after)
        data = resp.json()
        choices = data.get("choices") or []
        if not choices:
            raise ProviderError("Groq returned no choices", provider="groq", model=spec.id)
        text = (choices[0].get("message") or {}).get("content") or ""
        usage = data.get("usage") or {}
        return Completion(
            text=text,
            model=spec.id,
            provider="groq",
            latency_ms=latency,
            prompt_tokens=int(usage.get("prompt_tokens") or 0),
            completion_tokens=int(usage.get("completion_tokens") or 0),
        )

    async def complete(
        self,
        spec: ModelSpec,
        messages: list[dict],
        *,
        temperature: float = 0.2,
        max_tokens: int = 1400,
        json_mode: bool = False,
        attempts: int = 4,
    ) -> Completion:
        last: ProviderError | None = None
        await self._pace(spec)
        for attempt in range(attempts):
            try:
                async with self._sem:
                    if spec.provider == "gemini":
                        return await self._call_gemini(spec, messages, temperature=temperature,
                                                       max_tokens=max_tokens, json_mode=json_mode)
                    if spec.provider == "groq":
                        return await self._call_groq(spec, messages, temperature=temperature,
                                                     max_tokens=max_tokens, json_mode=json_mode)
                    return await self._call_openrouter(spec, messages, temperature=temperature,
                                                       max_tokens=max_tokens, json_mode=json_mode)
            except ProviderError as exc:
                last = exc
                if not exc.retryable or attempt == attempts - 1:
                    raise
                if exc.retry_after:
                    delay = min(exc.retry_after + 0.75, 30.0)
                else:
                    delay = min(2 ** (attempt + 1), 20.0)
                # Learn the model's real pacing so later calls stop colliding with it.
                self._cooldown[spec.id] = time.monotonic() + delay
                await asyncio.sleep(delay)
            except (httpx.TimeoutException, httpx.TransportError) as exc:
                last = ProviderError(f"Network error: {type(exc).__name__}", provider=spec.provider, model=spec.id, retryable=True)
                if attempt == attempts - 1:
                    raise last from exc
                await asyncio.sleep(min(2 ** attempt, 8.0))
        raise last or ProviderError("Unknown provider failure", provider=spec.provider, model=spec.id)

    async def _pace(self, spec: ModelSpec) -> None:
        """Space requests per model. Free-tier Gemini limits are per model and per minute,
        so pacing proactively is far cheaper than absorbing 429s and backing off."""
        if spec.provider == "openrouter":
            interval = OPENROUTER_MIN_INTERVAL
        elif spec.provider == "groq":
            interval = GROQ_MIN_INTERVAL
        else:
            interval = MIN_CALL_INTERVAL
        lock = self._pace_locks.setdefault(spec.id, asyncio.Lock())
        async with lock:
            now = time.monotonic()
            cooldown_wait = self._cooldown.get(spec.id, 0.0) - now
            elapsed = now - self._last_call.get(spec.id, 0.0)
            wait = max(cooldown_wait, interval - elapsed)
            if wait > 0:
                await asyncio.sleep(wait)
            self._last_call[spec.id] = time.monotonic()

    # ------------------------------------------------------------- availability
    async def probe_model(self, spec: ModelSpec) -> tuple[bool, str]:
        cached = self._model_cache.get(spec.id)
        if cached and time.time() - cached[2] < AVAILABILITY_TTL:
            return cached[0], cached[1]
        try:
            await asyncio.wait_for(
                self.complete(
                    spec,
                    [{"role": "user", "content": "Reply with the single word: READY"}],
                    temperature=0.0,
                    max_tokens=24,
                    attempts=2,
                ),
                timeout=PROBE_TIMEOUT,
            )
            result = (True, "")
        except asyncio.TimeoutError:
            result = (False, f"Probe timed out after {int(PROBE_TIMEOUT)}s")
        except ProviderError as exc:
            result = (False, str(exc))
        self._model_cache[spec.id] = (result[0], result[1], time.time())
        return result

    async def resolve(self, candidates: list[ModelSpec], want: int) -> tuple[list[ModelSpec], list[dict]]:
        """Return the first `want` candidates that are actually live, plus a rejection log.

        Probes run in concurrent batches and stop as soon as the panel is full: probing all
        ~23 candidates on every scan burned the free-tier request budget for nothing.
        Results keep the caller's preference order.
        """
        unique = list({spec.id: spec for spec in candidates}.values())
        live: list[ModelSpec] = []
        rejected: list[dict] = []
        batch = max(want, 4)
        for start in range(0, len(unique), batch):
            if len(live) >= want:
                break
            chunk = unique[start : start + batch]
            outcomes = await asyncio.gather(*(self.probe_model(spec) for spec in chunk))
            for spec, (ok, reason) in zip(chunk, outcomes):
                if ok:
                    if len(live) < want:
                        live.append(spec)
                else:
                    rejected.append({"model": spec.id, "label": spec.label, "reason": _friendly(reason)})
        return live, rejected

    def provider_state(self, name: str) -> ProviderState:
        return self._states[name]

    def mark_provider(self, name: str, *, available: bool, reason: str) -> None:
        state = self._states.get(name)
        if state:
            state.available = available
            state.reason = reason
            state.checked_at = time.time()

    async def health(self, *, force: bool = False) -> dict:
        """Report each provider's real state. Never claims availability it cannot back up.

        Cached for HEALTH_TTL: the console calls this on every page view, and an uncached
        probe meant two outbound requests per view (slow pages, wasted free-tier quota).
        """
        if not force and self._health_cache and time.time() - self._health_cache[0] < HEALTH_TTL:
            return self._health_cache[1]
        async with self._health_lock:
            if not force and self._health_cache and time.time() - self._health_cache[0] < HEALTH_TTL:
                return self._health_cache[1]
            state = await self._probe_health()
            self._health_cache = (time.time(), state)
            return state

    async def _probe_health(self) -> dict:
        client = await self.client()

        # OpenRouter: credits decide paid vs free-only; both need a valid key.
        or_state = self._states["openrouter"]
        if or_state.configured:
            try:
                resp = await client.get(
                    f"{OPENROUTER_BASE}/credits",
                    headers={"Authorization": f"Bearer {os.environ['OPENROUTER_API_KEY']}"},
                    timeout=15.0,
                )
                if resp.status_code == 200:
                    data = (resp.json() or {}).get("data") or {}
                    balance = float(data.get("total_credits") or 0) - float(data.get("total_usage") or 0)
                    if balance <= 0.01:
                        self.mark_provider(
                            "openrouter", available=True,
                            reason="Key valid, no credit: free-tier models only (50 requests/day cap). "
                                   "Add credit to seat the paid frontier roster.",
                        )
                    else:
                        self.mark_provider("openrouter", available=True,
                                           reason=f"${balance:.2f} credit available: paid and free models.")
                else:
                    self.mark_provider("openrouter", available=False,
                                       reason=f"Key check failed (HTTP {resp.status_code}).")
            except Exception as exc:  # noqa: BLE001 - health must never crash the app
                self.mark_provider("openrouter", available=False, reason=f"Unreachable: {type(exc).__name__}")
        else:
            self.mark_provider("openrouter", available=False, reason="No OpenRouter key configured.")

        # Groq: a key plus a successful model listing.
        gq = self._states["groq"]
        if gq.configured:
            try:
                resp = await client.get(
                    f"{GROQ_BASE}/models",
                    headers={"Authorization": f"Bearer {os.environ['GROQ_API_KEY']}"},
                    timeout=15.0,
                )
                if resp.status_code == 200:
                    count = len((resp.json() or {}).get("data") or [])
                    self.mark_provider("groq", available=True, reason=f"{count} models reachable.")
                else:
                    self.mark_provider("groq", available=False, reason=f"Key rejected (HTTP {resp.status_code}).")
            except Exception as exc:  # noqa: BLE001
                self.mark_provider("groq", available=False, reason=f"Unreachable: {type(exc).__name__}")
        else:
            self.mark_provider("groq", available=False,
                               reason="No Groq key configured. Set GROQ_API_KEY to seat Groq models.")

        # Gemini: key presence is sufficient; per-model quota is discovered at probe time.
        gm = self._states["gemini"]
        gm.available = gm.configured
        gm.reason = "Direct Gemini API key configured." if gm.configured else "No Gemini key configured."

        out = {}
        for name, state in self._states.items():
            out[name] = {"configured": state.configured, "available": state.available, "reason": state.reason}
        return out


def _gemini_error(resp: httpx.Response) -> tuple[str, bool, float]:
    try:
        err = resp.json().get("error", {})
    except Exception:  # noqa: BLE001
        return f"HTTP {resp.status_code}", resp.status_code >= 500, 0.0
    full = str(err.get("message", ""))
    msg = full[:280]
    status = err.get("code", resp.status_code)
    if "limit: 0" in msg:
        return "This model has zero free-tier quota on the configured key.", False, 0.0
    if status == 404:
        return "Model is not available to this account.", False, 0.0
    if status == 429:
        delay = _retry_delay(full)
        if delay and delay > 120:
            return "Daily quota exhausted for this model on the free tier.", False, 0.0
        return f"Rate limit reached{f'; retry in ~{delay}s' if delay else ''}.", True, float(delay or 0)
    return msg or f"HTTP {status}", status in (500, 502, 503, 504), 0.0


def _openrouter_error(resp: httpx.Response) -> tuple[str, bool, float]:
    try:
        err = resp.json().get("error", {})
    except Exception:  # noqa: BLE001
        return f"HTTP {resp.status_code}", resp.status_code >= 500, 0.0
    msg = str(err.get("message", ""))[:280]
    if "insufficient credits" in msg.lower():
        return "Insufficient OpenRouter credits for this model.", False, 0.0
    if "free-models-per-day" in msg.lower():
        return "OpenRouter free-model daily quota exhausted.", False, 0.0
    if "rate limit" in msg.lower():
        return "OpenRouter rate limit reached.", True, 5.0
    return msg or f"HTTP {resp.status_code}", resp.status_code in (500, 502, 503, 504), 0.0


def _groq_error(resp: httpx.Response) -> tuple[str, bool, float]:
    try:
        err = resp.json().get("error", {})
    except Exception:  # noqa: BLE001
        return f"HTTP {resp.status_code}", resp.status_code >= 500, 0.0
    msg = str(err.get("message", ""))[:280]
    status = resp.status_code
    if status == 401:
        return "Groq rejected the API key.", False, 0.0
    if status == 429:
        retry = _retry_delay(msg)
        return f"Groq rate limit reached{f'; retry in ~{retry}s' if retry else ''}.", True, float(retry or 3)
    if status == 404:
        return "Model is not available on this Groq account.", False, 0.0
    return msg or f"HTTP {status}", status in (500, 502, 503, 504), 0.0


def _retry_delay(msg: str) -> int | None:
    m = re.search(r"retry in (?:(\d+)h)?(?:(\d+)m)?([\d.]+)s", msg)
    if not m:
        return None
    h, mi, s = m.groups()
    total = int(h or 0) * 3600 + int(mi or 0) * 60 + float(s or 0)
    return int(total)


def _friendly(reason: str) -> str:
    reason = reason.strip()
    return reason[:200] if reason else "Unavailable"


def extract_json(text: str) -> dict:
    """Pull the first JSON object out of a model response, tolerating fences and prose."""
    if not text:
        raise ValueError("empty response")
    cleaned = text.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned)
        cleaned = re.sub(r"\s*```$", "", cleaned)
    try:
        return json.loads(cleaned)
    except json.JSONDecodeError:
        pass
    start = cleaned.find("{")
    if start == -1:
        raise ValueError("no JSON object in response")
    depth, in_str, esc = 0, False, False
    for i in range(start, len(cleaned)):
        ch = cleaned[i]
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return json.loads(cleaned[start : i + 1])
    raise ValueError("unbalanced JSON in response")


llm = LLM()
