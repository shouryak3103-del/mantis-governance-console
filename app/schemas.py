"""Validated schemas for council output. Defaults keep partial model JSON usable."""

from __future__ import annotations

from pydantic import BaseModel, Field, field_validator

SEVERITIES = {"critical", "high", "medium", "low", "info"}


class ReviewFinding(BaseModel):
    title: str = "Untitled finding"
    severity: str = "medium"
    why: str = ""
    evidence_ref: str = ""
    remediation: str = ""
    frameworks: list[str] = Field(default_factory=list)

    @field_validator("severity")
    @classmethod
    def _norm_sev(cls, v: str) -> str:
        v = (v or "medium").strip().lower()
        return v if v in SEVERITIES else "medium"

    @field_validator("frameworks", mode="before")
    @classmethod
    def _coerce_list(cls, v):
        if isinstance(v, str):
            return [v]
        return v or []


class LensReview(BaseModel):
    verdict: str = ""
    risk_rating: str = "medium"
    findings: list[ReviewFinding] = Field(default_factory=list)
    top_actions: list[str] = Field(default_factory=list)
    governance_gaps: list[str] = Field(default_factory=list)
    confidence: float = 0.6

    @field_validator("risk_rating")
    @classmethod
    def _norm_risk(cls, v: str) -> str:
        v = (v or "medium").strip().lower()
        return v if v in SEVERITIES else "medium"

    @field_validator("top_actions", "governance_gaps", mode="before")
    @classmethod
    def _coerce(cls, v):
        if isinstance(v, str):
            return [v]
        return v or []

    @field_validator("confidence")
    @classmethod
    def _clamp(cls, v: float) -> float:
        try:
            return max(0.0, min(1.0, float(v)))
        except (TypeError, ValueError):
            return 0.6


class ConsolidatedReview(BaseModel):
    summary: str = ""
    risk_rating: str = "medium"
    findings: list[ReviewFinding] = Field(default_factory=list)
    strengths: list[str] = Field(default_factory=list)
    top_actions: list[str] = Field(default_factory=list)
    confidence: float = 0.6

    @field_validator("risk_rating")
    @classmethod
    def _norm_risk(cls, v: str) -> str:
        v = (v or "medium").strip().lower()
        return v if v in SEVERITIES else "medium"

    @field_validator("top_actions", "strengths", mode="before")
    @classmethod
    def _coerce(cls, v):
        if isinstance(v, str):
            return [v]
        return v or []


class PeerFeedback(BaseModel):
    reviewer: str = ""
    scores: dict[str, float] = Field(default_factory=dict)
    feedback: list[str] = Field(default_factory=list)
    disagreements: list[str] = Field(default_factory=list)
    missed_risks: list[str] = Field(default_factory=list)
    best_review: str = ""

    @field_validator("feedback", "disagreements", "missed_risks", mode="before")
    @classmethod
    def _coerce(cls, v):
        if isinstance(v, str):
            return [v]
        return v or []

    @field_validator("scores", mode="before")
    @classmethod
    def _coerce_scores(cls, v):
        if not isinstance(v, dict):
            return {}
        out = {}
        for k, val in v.items():
            try:
                out[str(k)] = max(0.0, min(10.0, float(val)))
            except (TypeError, ValueError):
                continue
        return out


class SafeguardResult(BaseModel):
    verdict: str = ""
    critical_gaps: list[str] = Field(default_factory=list)
    guardrails: list[str] = Field(default_factory=list)
    prompt_injection_risk: str = "low"
    unsupported_claims: list[str] = Field(default_factory=list)
    confidence: float = 0.6

    @field_validator("critical_gaps", "guardrails", "unsupported_claims", mode="before")
    @classmethod
    def _coerce(cls, v):
        if isinstance(v, str):
            return [v]
        return v or []


class Verdict(BaseModel):
    headline: str = ""
    executive_summary: str = ""
    overall_risk: str = "medium"
    risk_score: float = 50.0
    decision: str = ""
    priorities: list[dict] = Field(default_factory=list)
    compliance: list[dict] = Field(default_factory=list)
    safeguards: list[str] = Field(default_factory=list)
    confidence: float = 0.6

    @field_validator("overall_risk")
    @classmethod
    def _norm_risk(cls, v: str) -> str:
        v = (v or "medium").strip().lower()
        return v if v in SEVERITIES else "medium"

    @field_validator("risk_score")
    @classmethod
    def _clamp(cls, v: float) -> float:
        try:
            return max(0.0, min(100.0, float(v)))
        except (TypeError, ValueError):
            return 50.0
