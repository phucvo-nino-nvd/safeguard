"""Detectors schema: findings and the vocabulary they use. Ported from scop3.core.models."""

from __future__ import annotations

from enum import Enum
from typing import Any, Optional

from pydantic import Field

from backend.core.schema import Model


class Severity(str, Enum):
    """Ordered severity ladder. ``rank`` gives a monotonic numeric weight."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}[self.value]


class Category(str, Enum):
    """Which dimension a finding belongs to (drives grouping + weighting)."""

    HEADER = "header"
    AUTH = "auth"
    URL = "url"
    ATTACHMENT = "attachment"
    CONTENT = "content"
    AI_AUTHORSHIP = "ai_authorship"
    SCAM = "scam"            # messaging scam patterns (smishing, BEC, romance, ...)
    WEB = "web"             # live web analysis (DNS/RDAP/TLS/CT/page structure)
    BRAND = "brand"         # platform/brand impersonation verification
    INTEL = "intel"         # threat-intel reputation (feeds / keyed APIs)
    OTHER = "other"


class Finding(Model):
    """A single observation from an analyzer. Findings are the atoms of scoring."""

    id: str = Field(..., description="Stable code, e.g. 'HEADER_FROM_RETURNPATH_MISMATCH'")
    analyzer: str = Field(..., description="Module that produced it, e.g. 'header_forensics'")
    category: Category
    severity: Severity
    title: str
    description: str
    evidence: dict[str, Any] = Field(default_factory=dict)
    confidence: float = Field(1.0, ge=0.0, le=1.0, description="How sure the analyzer is")
    recommendation: Optional[str] = None
    tags: list[str] = Field(default_factory=list)
    attack_technique: Optional[str] = Field(None, description="MITRE ATT&CK id, e.g. 'T1566.002'")
    defense_ref: Optional[str] = Field(None, description="MITRE D3FEND ref, e.g. 'D3-URLA'")
    # i18n: analyzers keep English in title/description/recommendation (source of truth + fallback)
    # and set i18n_key (+ i18n_params for interpolation) so renderers can translate at display time.
    i18n_key: Optional[str] = Field(None, description="Catalog key 'namespace.slug' for translation")
    i18n_params: dict[str, Any] = Field(default_factory=dict, description="Interpolation values")


class AuthorshipResult(Model):
    """Output of the AI-authorship detector. Probabilistic — a signal, never proof."""

    p_ai: float = Field(..., ge=0.0, le=1.0, description="Estimated P(text written by an LLM)")
    confidence: float = Field(..., ge=0.0, le=1.0)
    label: str = Field(..., description="'human', 'ai', or 'uncertain'")
    perplexity: Optional[float] = None
    burstiness: Optional[float] = None
    stylometry: dict[str, Any] = Field(default_factory=dict)
    judge: Optional[dict[str, Any]] = None
    signals: list[dict[str, Any]] = Field(default_factory=list)
    limitations: str = (
        "Probabilistic and evadable. Short texts, machine translation, and human-edited "
        "AI output all reduce reliability. Treat as a signal, not evidence."
    )


class IOC(Model):
    """A residual indicator of compromise extracted during analysis (for the report/appendix)."""

    type: str = Field(..., description="'url' | 'domain' | 'ip' | 'email' | 'phone' | 'sha256'")
    value: str
    defanged: Optional[str] = None
    reputation: Optional[str] = Field(None, description="'malicious'|'suspicious'|'clean'|'unknown'|'unresolvable'")
    source: Optional[str] = Field(None, description="which analyzer/feed surfaced it")
    detail: Optional[str] = None
