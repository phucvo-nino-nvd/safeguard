"""Assessor: fold findings into one auditable verdict + run the full static chain.

Ported from ``scop3/scoring/risk_engine.py`` (RiskEngine) and the second half of
``scop3/pipeline.py`` (``analyze_artifact``: intake artifact -> detectors -> score -> IOCs).
Original RiskEngine notes:
Explainable risk scoring: many findings -> one auditable 0-100 verdict.

The analyst needs a number *and* the "why". Two design choices deliver that:

- **Noisy-OR combination.** Each finding is treated as an independent piece of evidence with
  a probability-like weight ``p = severity_points * confidence * category_weight / 100``.
  The overall risk is ``1 - Π(1 - p_i)``. This is bounded to [0, 1], monotonic (more evidence
  never lowers the score), and has natural diminishing returns — ten weak signals don't
  masquerade as one catastrophic one, and a single ``critical`` still dominates.

- **Additive attribution.** The final score is decomposed back onto the categories by their
  marginal contribution (score minus the score you'd get with that category removed), then
  renormalised to sum to the total. That yields the "top contributing factors" a report can
  show without hand-waving.

An optional data-driven score can be reported *alongside* (never instead of) the rules score.
"""

from __future__ import annotations

from datetime import datetime, timezone
from math import prod
from pathlib import Path
from typing import Optional, Sequence, Union

from fastapi import APIRouter, HTTPException
from fastapi.responses import JSONResponse

from core.config import Config
from core.logging import get_logger
from assessor.schema import AnalysisResult, CaseAssessment, CaseVerdict, SignalContribution, Verdict
from detectors.schema import AuthorshipResult, Category, Finding, Severity
from core import settings_store
from detectors.analyzers.base import BaseAnalyzer
from core.textutils import match_phrases
from detectors.main import _SAFE_PAYMENT, detect, detect_transaction
from extractor.schema import TransactionFacts
from intake.parser import parse_bytes, parse_file
from intake.schema import EmailArtifact, SourceType
from store.main import SessionStore, get_artifact, open_session_store

log = get_logger("risk_engine")


class RiskEngine:
    def __init__(self, config: Config):
        self.config = config
        self.sev_points = config.scoring.severity_points
        self.weights = config.scoring.weights

    # -- per-finding probability-like weight ---------------------------------
    def _finding_p(self, f: Finding) -> float:
        sev = f.severity if isinstance(f.severity, str) else f.severity.value
        points = float(self.sev_points.get(sev, 0.0))
        weight = float(self.weights.get(self._cat_value(f.category), 1.0))
        p = points * float(f.confidence) * weight / 100.0
        return max(0.0, min(0.99, p))

    @staticmethod
    def _cat_value(category) -> str:
        return category.value if isinstance(category, Category) else category

    @staticmethod
    def _noisy_or(ps: list[float]) -> float:
        return 1.0 - prod((1.0 - p) for p in ps) if ps else 0.0

    def score(
        self,
        findings: list[Finding],
        *,
        artifact: Optional[EmailArtifact] = None,
        authorship: Optional[AuthorshipResult] = None,
        analyzer_status: Optional[dict[str, str]] = None,
        ml_score: Optional[float] = None,
    ) -> AnalysisResult:
        scoring = findings  # findings drive the score; INFO ones contribute ~0
        per_finding = {id(f): self._finding_p(f) for f in scoring}
        all_ps = list(per_finding.values())
        total_p = self._noisy_or(all_ps)
        final_score = round(100.0 * total_p, 1)

        # Group by category for attribution.
        by_cat: dict[str, list[Finding]] = {}
        for f in scoring:
            by_cat.setdefault(self._cat_value(f.category), []).append(f)

        contributions: list[SignalContribution] = []
        marginals: dict[str, float] = {}
        for cat, cat_findings in by_cat.items():
            others = [per_finding[id(f)] for f in scoring if self._cat_value(f.category) != cat]
            score_without = 100.0 * self._noisy_or(others)
            marginals[cat] = max(0.0, final_score - score_without)

        marginal_sum = sum(marginals.values()) or 1.0
        for cat, cat_findings in by_cat.items():
            cat_raw = 100.0 * self._noisy_or([per_finding[id(f)] for f in cat_findings])
            contribution = round(final_score * marginals[cat] / marginal_sum, 1)
            top = max(cat_findings, key=lambda f: self._finding_p(f))
            contributions.append(
                SignalContribution(
                    signal=cat,
                    category=cat,  # type: ignore[arg-type]
                    raw_score=round(cat_raw, 1),
                    weight=float(self.weights.get(cat, 1.0)),
                    contribution=contribution,
                    detail=f"{len(cat_findings)} finding(s); strongest: {top.title}",
                    finding_ids=[f.id for f in cat_findings],
                )
            )
        contributions.sort(key=lambda c: c.contribution, reverse=True)

        verdict = self._verdict(final_score)
        result = AnalysisResult(
            artifact_ref=artifact.artifact_id if artifact else "unknown",
            created_at=datetime.now(timezone.utc),
            findings=list(findings),
            score=final_score,
            verdict=verdict,
            contributions=contributions,
            authorship=authorship,
            summary=self._summary(final_score, verdict, contributions, findings),
            analyzer_status=analyzer_status or {},
            ml_score=ml_score,
        )
        return result

    def _verdict(self, score: float) -> Verdict:
        if score >= self.config.scoring.likely_phishing_threshold:
            return Verdict.LIKELY_PHISHING
        if score >= self.config.scoring.suspicious_threshold:
            return Verdict.SUSPICIOUS
        return Verdict.BENIGN

    def _summary(
        self,
        score: float,
        verdict: Verdict,
        contributions: list[SignalContribution],
        findings: list[Finding],
    ) -> str:
        n_high = sum(
            1 for f in findings
            if (f.severity if isinstance(f.severity, str) else f.severity.value) in ("high", "critical")
        )
        verdict_label = verdict.value if isinstance(verdict, Verdict) else verdict
        top = contributions[0].signal if contributions else "none"
        return (
            f"Verdict: {verdict_label.replace('_', ' ')} (score {score}/100). "
            f"{n_high} high/critical finding(s). "
            f"Primary driver: {top}."
        )


def feature_vector(findings: list[Finding], config: Config) -> dict[str, float]:
    """Flat features for the OPTIONAL ML classifier (trained in eval/benchmark.py).

    Deliberately simple and interpretable: per-category max severity rank + finding count.
    Reported *alongside* the rules score, never replacing it.
    """
    cats = [c.value for c in Category]
    feats: dict[str, float] = {}
    for c in cats:
        cat_findings = [
            f for f in findings
            if (f.category if isinstance(f.category, str) else f.category.value) == c
        ]
        max_rank = max(
            (Severity(f.severity if isinstance(f.severity, str) else f.severity.value).rank
             for f in cat_findings),
            default=0,
        )
        feats[f"{c}_count"] = float(len(cat_findings))
        feats[f"{c}_maxsev"] = float(max_rank)
    return feats



# --------------------------------------------------------------------------- #
# Full static chain (was scop3/pipeline.py)
# --------------------------------------------------------------------------- #
# Single source of truth for the optional trained-model location (writer in
# eval/benchmark.py and reader here must agree, regardless of CWD).
MODEL_PATH = Path(__file__).resolve().parent.parent / "eval" / "model.joblib"


def analyze_artifact(
    artifact: EmailArtifact,
    config: Optional[Config] = None,
    analyzers: Optional[Sequence[BaseAnalyzer]] = None,
) -> AnalysisResult:
    """Run every enabled analyzer over an artifact and fold the findings into a verdict."""
    config = config or settings_store.CONFIG
    findings, status, authorship = detect(artifact, config, analyzers)

    ml_score = None
    if config.scoring.enable_ml:
        ml_score = _optional_ml_score(findings, config, status)

    result = RiskEngine(config).score(
        findings, artifact=artifact, authorship=authorship,
        analyzer_status=status, ml_score=ml_score,
    )
    result.source_type = artifact.source_type
    result.iocs = _extract_iocs(artifact, config)
    log.info("analyzed %s [%s] -> %s (%.1f)", artifact.artifact_id, result.source_type,
             result.verdict, result.score)
    return result


def analyze_file(
    path: Union[str, Path], config: Optional[Config] = None
) -> tuple[EmailArtifact, AnalysisResult]:
    artifact = parse_file(path)
    return artifact, analyze_artifact(artifact, config)


def analyze_bytes(
    raw: bytes, config: Optional[Config] = None, source_path: Optional[str] = None
) -> tuple[EmailArtifact, AnalysisResult]:
    artifact = parse_bytes(raw, source_path=source_path)
    return artifact, analyze_artifact(artifact, config)


def _extract_iocs(artifact: EmailArtifact, config: Config):
    """Collect residual IOCs, annotated with reputation when the intel store is reachable."""
    from detectors.iocs import extract_iocs

    store = None
    try:
        from verifiers.threat_intel import ThreatIntelStore

        store = ThreatIntelStore(config)
        store.connect()
        return extract_iocs(artifact, store)
    except Exception as exc:  # noqa: BLE001 — IOC reputation is best-effort
        log.debug("IOC reputation unavailable: %s", exc)
        return extract_iocs(artifact, None)
    finally:
        if store is not None:
            store.close()


def _optional_ml_score(findings, config: Config, status: dict) -> Optional[float]:
    """Load a persisted sklearn model (trained by eval/benchmark.py) if present.

    Reported *alongside* the rules score, never instead of it. Absent model -> None.
    """
    if not MODEL_PATH.is_file():
        status["ml"] = "skipped:no trained model"
        return None
    try:
        import joblib  # type: ignore

        bundle = joblib.load(MODEL_PATH)
        model, feat_names = bundle["model"], bundle["features"]
        feats = feature_vector(findings, config)
        x = [[feats.get(name, 0.0) for name in feat_names]]
        proba = float(model.predict_proba(x)[0][1]) * 100.0
        status["ml"] = "ok"
        return round(proba, 1)
    except Exception as exc:  # noqa: BLE001
        status["ml"] = f"error:{type(exc).__name__}"
        return None


# --------------------------------------------------------------------------- #
# Case-level assessment (a session = one purchase)
# --------------------------------------------------------------------------- #
# ponytail: verifiers for these are not wired yet; replace with their real NO_MATCH /
# NOT_CHECKED / TOOL_ERROR statuses when they are.
NOT_CHECKED = ["bank_account_reputation", "market_price", "reverse_image"]

_KEY_FACTS = ("product", "asking_price", "payment_method")
_SUMMARY = {
    CaseVerdict.HIGH_RISK: "Rủi ro cao: dừng giao dịch, không chuyển tiền hay gửi mã OTP.",
    CaseVerdict.SUSPICIOUS: "Có dấu hiệu đáng ngờ: chỉ trả tiền sau khi đã kiểm tra hàng tận tay.",
    CaseVerdict.VERIFICATION_REQUIRED: "Chưa đủ thông tin để đánh giá: thiếu dữ kiện không có nghĩa là an toàn.",
    CaseVerdict.LOW_RISK: "Chưa thấy dấu hiệu rủi ro và bạn được kiểm tra hàng trước khi trả tiền. "
                          "Vẫn kiểm tra kỹ máy khi nhận.",
}


def _evidence_findings(att: dict, config: Config) -> list[Finding]:
    """Per-evidence findings: the upload-time result if still cached, else re-run on the stored text."""
    from intake.main import ingest_text  # local: intake.main imports this module

    hit = get_artifact(att["artifact_id"])
    if hit is not None:
        return list(hit[1].findings)
    if not att.get("text"):
        return []
    return list(analyze_artifact(ingest_text(att["text"], SourceType.CHAT), config).findings)


def _dedupe(findings: list[Finding], engine: RiskEngine) -> list[Finding]:
    """Same cue on several screenshots of one chat is one signal, not several (noisy-OR would stack it)."""
    best: dict[str, Finding] = {}
    for f in findings:
        if f.id not in best or engine._finding_p(f) > engine._finding_p(best[f.id]):
            best[f.id] = f
    return list(best.values())


def assess_case(store: SessionStore, session_id: str, config: Config) -> CaseAssessment:
    """Fold every piece of evidence + the latest extracted facts into one case verdict.

    Deterministic, no LLM call: it reads what /assistant/upload and /extract stored.
    """
    atts = store.get_attachments(session_id)
    versions = store.get_facts(session_id)
    facts = TransactionFacts.model_validate(versions[-1]["facts"]) if versions else None

    engine = RiskEngine(config)
    findings = [f for a in atts for f in _evidence_findings(a, config)]
    if facts is not None:
        findings += detect_transaction(facts)
    findings = _dedupe(findings, engine)
    scored = engine.score(findings)

    evidence_ids = {a["artifact_id"] for a in atts if a.get("text")}
    stale = facts is not None and set(facts.based_on) != evidence_ids
    missing = ["facts_not_extracted"] if facts is None else [k for k in _KEY_FACTS if getattr(facts, k) is None]
    if facts is not None and not (facts.seller_name or facts.seller_contacts):
        missing.append("seller_identity")

    def _sev(f: Finding) -> str:
        return f.severity if isinstance(f.severity, str) else f.severity.value

    pay_after_inspection = bool(facts and facts.payment_method
                                and match_phrases(f"{facts.payment_method.value} {facts.payment_method.quote}",
                                                  _SAFE_PAYMENT))
    if any(_sev(f) == "critical" for f in findings) or scored.score >= config.scoring.likely_phishing_threshold:
        verdict = CaseVerdict.HIGH_RISK  # a critical sign alone stops the deal (noisy-OR caps it near 59)
    elif scored.score >= config.scoring.suspicious_threshold:
        verdict = CaseVerdict.SUSPICIOUS
    elif (not missing and not stale and pay_after_inspection
          and not any(_sev(f) in ("medium", "high") for f in findings)):
        verdict = CaseVerdict.LOW_RISK
    else:
        verdict = CaseVerdict.VERIFICATION_REQUIRED

    return CaseAssessment(
        session_id=session_id, verdict=verdict, score=scored.score, summary=_SUMMARY[verdict],
        findings=findings, contributions=scored.contributions,
        facts_version=versions[-1]["version"] if versions else None, facts_stale=stale,
        missing=missing, not_checked=list(NOT_CHECKED),
    )


# --------------------------------------------------------------------------- #
# Endpoints
# --------------------------------------------------------------------------- #
router = APIRouter(tags=["assessor"])


@router.get("/result/{artifact_id}")
def result(artifact_id: str) -> JSONResponse:
    pair = get_artifact(artifact_id)
    if pair is None:
        raise HTTPException(status_code=404, detail="unknown or expired artifact id")
    return JSONResponse(pair[1].model_dump(mode="json"))


@router.get("/assess/{session_id}", response_model=CaseAssessment)
def assess(session_id: str) -> CaseAssessment:
    store = open_session_store()
    try:
        if store.get_session(session_id) is None:
            raise HTTPException(status_code=404, detail="unknown session")
        return assess_case(store, session_id, settings_store.effective())
    finally:
        store.close()
