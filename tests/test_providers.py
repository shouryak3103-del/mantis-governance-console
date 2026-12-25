"""Provider roster composition: every provider is represented and interleaved."""

from __future__ import annotations

from app import config
from app.council import council_candidates, reviewer_candidates, _interleave


def test_every_provider_has_models():
    for provider in config.PROVIDERS:
        assert config.COUNCIL_ORDER[provider], provider
        assert all(spec.provider == provider for spec in config.COUNCIL_ORDER[provider])


def test_openrouter_and_groq_are_configured():
    ids = {spec.provider for spec in config.OPENROUTER_FREE + config.OPENROUTER_PAID}
    assert ids == {"openrouter"}
    assert all(spec.provider == "groq" for spec in config.GROQ_MODELS)
    assert any(spec.id.startswith("z-ai/glm") for spec in config.OPENROUTER_FREE)


def test_interleave_round_robins_providers():
    merged = _interleave([
        [config.OPENROUTER_FREE[0], config.OPENROUTER_FREE[1]],
        [config.GROQ_MODELS[0]],
        [config.GEMINI_MODELS[0]],
    ])
    assert [spec.provider for spec in merged] == ["openrouter", "groq", "gemini", "openrouter"]
    assert len({spec.id for spec in merged}) == len(merged)


def test_council_candidates_cover_all_live_providers():
    health = {
        "openrouter": {"available": True},
        "groq": {"available": True},
        "gemini": {"available": True},
    }
    candidates = council_candidates(health)
    assert {spec.provider for spec in candidates[:3]} == {"openrouter", "groq", "gemini"}
    assert len({spec.id for spec in candidates}) == len(candidates)


def test_council_candidates_skip_unavailable_providers():
    health = {
        "openrouter": {"available": False},
        "groq": {"available": False},
        "gemini": {"available": True},
    }
    assert {spec.provider for spec in council_candidates(health)} == {"gemini"}


def test_council_candidates_fall_back_when_nothing_is_live():
    candidates = council_candidates({})
    assert candidates
    assert {spec.provider for spec in candidates} == set(config.PROVIDERS)


def test_reviewer_candidates_are_distinct_and_non_empty():
    health = {p: {"available": True} for p in config.PROVIDERS}
    reviewers = reviewer_candidates(health)
    assert len({spec.id for spec in reviewers}) == len(reviewers)
    assert reviewers


def test_safeguard_order_prefers_a_different_provider():
    assert config.SAFEGUARD_ORDER
    assert config.SAFEGUARD_ORDER[0].provider in config.PROVIDERS


def test_model_ids_are_unique_across_rosters():
    seen = set()
    for roster in (config.OPENROUTER_FREE, config.OPENROUTER_PAID, config.GROQ_MODELS, config.GEMINI_MODELS):
        for spec in roster:
            assert spec.id not in seen, spec.id
            seen.add(spec.id)


# ------------------------------------------------- health cache + bounded probing
import asyncio
import time

import pytest

from app.config import ModelSpec
from app.providers import LLM


@pytest.mark.asyncio
async def test_health_is_cached_between_calls(monkeypatch):
    """Every page view calls /api/health; it must not hit the providers each time."""
    llm = LLM()
    calls = {"n": 0}

    async def fake_probe():
        calls["n"] += 1
        return {"gemini": {"configured": True, "available": True, "reason": "stub"}}

    monkeypatch.setattr(llm, "_probe_health", fake_probe)
    first = await llm.health()
    second = await llm.health()
    assert calls["n"] == 1
    assert first == second


@pytest.mark.asyncio
async def test_health_cache_can_be_forced(monkeypatch):
    llm = LLM()
    calls = {"n": 0}

    async def fake_probe():
        calls["n"] += 1
        return {}

    monkeypatch.setattr(llm, "_probe_health", fake_probe)
    await llm.health()
    await llm.health(force=True)
    assert calls["n"] == 2


@pytest.mark.asyncio
async def test_health_cache_expires(monkeypatch):
    llm = LLM()
    calls = {"n": 0}

    async def fake_probe():
        calls["n"] += 1
        return {}

    monkeypatch.setattr(llm, "_probe_health", fake_probe)
    monkeypatch.setattr("app.providers.HEALTH_TTL", 0.0)
    await llm.health()
    await llm.health()
    assert calls["n"] == 2


@pytest.mark.asyncio
async def test_resolve_stops_probing_once_the_panel_is_full(monkeypatch):
    """Probing all ~23 candidates per scan wasted the free-tier request budget."""
    llm = LLM()
    probed: list[str] = []

    async def fake_probe(spec):
        probed.append(spec.id)
        return True, ""

    monkeypatch.setattr(llm, "probe_model", fake_probe)
    candidates = [ModelSpec(f"m{i}", "openrouter", f"M{i}", "X", "free") for i in range(23)]
    live, rejected = await llm.resolve(candidates, 5)
    assert len(live) == 5
    assert rejected == []
    assert len(probed) == 5


@pytest.mark.asyncio
async def test_resolve_keeps_preference_order_and_reports_rejections(monkeypatch):
    llm = LLM()
    dead = {"m1", "m2"}

    async def fake_probe(spec):
        return (spec.id not in dead), "nope" if spec.id in dead else ""

    monkeypatch.setattr(llm, "probe_model", fake_probe)
    candidates = [ModelSpec(f"m{i}", "gemini", f"M{i}", "G", "fast") for i in range(6)]
    live, rejected = await llm.resolve(candidates, 3)
    assert [spec.id for spec in live] == ["m0", "m3", "m4"]
    assert {r["model"] for r in rejected} == {"m1", "m2"}
