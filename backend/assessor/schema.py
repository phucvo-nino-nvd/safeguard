"""Assessor schema: the scored verdict. Ported from scop3.core.models."""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Literal, Optional

from pydantic import Field

from core.schema import Model
from detectors.schema import IOC, AuthorshipResult, Category, Finding
from intake.schema import SourceType


class Verdict(str, Enum):
    BENIGN = "benign"
    SUSPICIOUS = "suspicious"
    LIKELY_PHISHING = "likely_phishing"


class SignalContribution(Model):
    """How much one signal moved the final score — the backbone of explainability."""

    signal: str
    category: Category
    raw_score: float = Field(..., description="0..100 signal strength before weighting")
    weight: float = Field(..., description="Config weight applied to this signal/category")
    contribution: float = Field(..., description="Points this signal added to the final score")
    detail: Optional[str] = None
    finding_ids: list[str] = Field(default_factory=list)


class AnalysisResult(Model):
    """Terminal artifact of the pipeline: verdict + score + the reasons behind them."""

    artifact_ref: str = Field(..., description="EmailArtifact.artifact_id")
    source_type: SourceType = SourceType.EMAIL
    created_at: Optional[datetime] = None

    findings: list[Finding] = Field(default_factory=list)
    score: float = Field(0.0, ge=0.0, le=100.0)
    verdict: Verdict = Verdict.BENIGN
    contributions: list[SignalContribution] = Field(default_factory=list)
    authorship: Optional[AuthorshipResult] = None

    summary: Optional[str] = None
    iocs: list[IOC] = Field(default_factory=list, description="Residual indicators for the appendix")
    analyzer_status: dict[str, str] = Field(
        default_factory=dict, description="analyzer -> 'ok'|'skipped'|'degraded:<reason>'|'error:<x>'"
    )
    ml_score: Optional[float] = Field(
        None, description="Optional data-driven score, reported *alongside* the rules score"
    )


class CaseVerdict(str, Enum):
    """Case-level outcome. There is deliberately no 'safe': the lowest level is ``low_risk``,
    and it is only reachable when the buyer can inspect before paying."""

    HIGH_RISK = "high_risk"                          # stop: critical sign or score >= likely threshold
    SUSPICIOUS = "suspicious"                        # score >= suspicious threshold
    VERIFICATION_REQUIRED = "verification_required"  # no strong red flag, but key facts unknown
    LOW_RISK = "low_risk"                            # facts known, pay-after-inspection, no medium+ sign


class Location(Model):
    """Where a reason was seen: which piece of evidence, and the exact words when known."""

    evidence_id: str
    file: Optional[str] = None
    quote: Optional[str] = Field(None, description="Words in that evidence; None = the evidence as a whole")
    note: Optional[str] = None


class Reason(Model):
    """One suspicious point, ready to show the user: what, why, what to do, and where."""

    finding_id: str
    severity: str
    title: str
    explanation: str
    advice: Optional[str] = None
    where: list[Location] = Field(default_factory=list)


class ToolRun(Model):
    name: str = Field(..., description="Analyzer name, e.g. 'scam_patterns'")
    status: str = Field(..., description="'ok' | 'skipped' | 'degraded' | 'error'")
    detail: Optional[str] = Field(None, description="Why it was skipped/degraded/errored")
    found: list[str] = Field(default_factory=list, description="Titles of the non-info findings it produced on this evidence")


class EvidenceSummary(Model):
    evidence_id: str
    file: Optional[str] = None
    kind: Optional[str] = None
    score: Optional[float] = Field(None, description="That evidence alone, 0-100; None = could not analyse")
    tools: list[ToolRun] = Field(default_factory=list, description="Analyzers that ran on this evidence")
    facts: list[str] = Field(default_factory=list, description="Key facts quoted from this evidence: product, asking_price, payment_method, seller_identity")
    product_hint: bool = Field(False, description="Image looks like a product photo but was not checked as one yet")


class Check(Model):
    target: str
    kind: str = Field(..., description="'phone' | 'email' | 'domain' | 'link' | 'image' | 'address' | 'vietqr' | 'bank_account' | 'channel' | 'product'")
    check: str = Field(..., description="'blacklist' | 'domain_age' | 'safe_browsing' | 'urlhaus' | 'virustotal' | 'expand' | 'reverse_image' | 'product_vision' | 'web_search' | 'geocode' | 'same_area' | 'place_reviews' | 'vietqr' | 'bank_account_reputation' | 'market_price' | 'channel_trust'")
    status: str = Field(..., description="'hit' | 'no_match' | 'not_checked' | 'tool_error' | 'ok' (geocode found / same_area agrees) | 'miss' (geocode: not on the map, place_reviews: no shop)")
    detail: Optional[str] = None
    reviews: list[str] = Field(default_factory=list, description="place_reviews: Google Maps reviews, 'N★ when: text'")
    url: Optional[str] = None
    evidence_ids: list[str] = Field(default_factory=list, description="Evidence the target was found in; empty = cross-evidence")


class TransferGate(Model):
    """Pre-transfer decision gate derived from verdict, findings, facts, and decoded VietQR."""

    action: Literal["stop", "caution", "verify_and_cap"]
    title: str
    detail: str
    bank_name: Optional[str] = None
    account_number: Optional[str] = None
    account_holder: Optional[str] = None
    amount_vnd: Optional[int] = None
    qr_amount_vnd: Optional[int] = None
    purpose: Optional[str] = None


class VerificationMessage(Model):
    label: str
    text: str
    why: str


class VerificationKit(Model):
    category_label: str
    messages: list[VerificationMessage] = Field(default_factory=list)
    checklist: list[str] = Field(default_factory=list)


class CaseAssessment(Model):
    session_id: str
    verdict: CaseVerdict
    score: float = Field(0.0, ge=0.0, le=100.0)
    summary: str
    findings: list[Finding] = Field(default_factory=list, description="Per-evidence + transaction, deduped by id")
    contributions: list[SignalContribution] = Field(default_factory=list)
    facts_version: Optional[int] = Field(None, description="Latest /extract version used; None = never extracted")
    facts_stale: bool = Field(False, description="Evidence was added/removed after that extraction")
    reasons: list[Reason] = Field(default_factory=list, description="Non-info findings, worst first, with locations")
    evidence: list[EvidenceSummary] = Field(default_factory=list, description="Per-evidence scores, upload order")
    missing: list[str] = Field(default_factory=list, description="Key facts not established by the evidence")
    not_checked: list[str] = Field(default_factory=list, description="Checks that did not run (NOT_CHECKED)")
    checks: list[Check] = Field(default_factory=list, description="Each phone/domain seen and what each lookup found")
    transfer_gate: Optional[TransferGate] = None
    verification_kit: Optional[VerificationKit] = None
