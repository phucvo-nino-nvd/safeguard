"""Detectors: run every enabled analyzer over an artifact -> findings + per-analyzer status.

Ported from the first half of ``scop3/pipeline.py``. Analyzers run in a fixed order, each in its
own try/except so one misbehaving analyzer can never sink the whole analysis. Whatever happened
to each analyzer (ran, skipped, degraded, errored) is recorded in the returned status dict so a
report can be honest about coverage. Scoring lives in ``backend.assessor``.
"""

from __future__ import annotations

from typing import Optional, Sequence

from backend.core.config import Config
from backend.core.logging import get_logger
from backend.detectors.analyzers.ai_authorship import AiAuthorshipAnalyzer
from backend.detectors.analyzers.attachment_analyzer import AttachmentAnalyzer
from backend.detectors.analyzers.base import BaseAnalyzer
from backend.detectors.analyzers.content_nlp import ContentNlpAnalyzer
from backend.detectors.analyzers.header_forensics import HeaderForensicsAnalyzer
from backend.detectors.analyzers.platform_verify import PlatformVerifyAnalyzer
from backend.detectors.analyzers.scam_patterns import ScamPatternsAnalyzer
from backend.detectors.analyzers.threat_intel import ThreatIntelAnalyzer
from backend.detectors.analyzers.url_analyzer import UrlAnalyzer
from backend.detectors.analyzers.web_live import WebLiveAnalyzer
from backend.detectors.schema import AuthorshipResult, Category, Finding, Severity
from backend.intake.schema import EmailArtifact

log = get_logger("detectors")

# Fixed analyzer order. Order does not affect scoring (findings are order-independent),
# but a stable order makes reports and logs reproducible.
ANALYZER_CLASSES: tuple[type[BaseAnalyzer], ...] = (
    HeaderForensicsAnalyzer,
    UrlAnalyzer,
    AttachmentAnalyzer,
    ContentNlpAnalyzer,
    AiAuthorshipAnalyzer,
    # v3 multichannel + live
    ScamPatternsAnalyzer,
    PlatformVerifyAnalyzer,
    WebLiveAnalyzer,
    ThreatIntelAnalyzer,
)


def default_analyzers() -> list[BaseAnalyzer]:
    return [cls() for cls in ANALYZER_CLASSES]


def detect(
    artifact: EmailArtifact,
    config: Config,
    analyzers: Optional[Sequence[BaseAnalyzer]] = None,
) -> tuple[list[Finding], dict[str, str], Optional[AuthorshipResult]]:
    """Run every enabled analyzer -> (findings, analyzer_status, authorship)."""
    analyzers = list(analyzers) if analyzers is not None else default_analyzers()

    findings: list[Finding] = []
    status: dict[str, str] = {}
    authorship: Optional[AuthorshipResult] = None

    for az in analyzers:
        if not az.is_enabled(config):
            status[az.name] = "skipped:disabled"
            continue
        try:
            produced = list(az.analyze(artifact, config) or [])
        except Exception as exc:  # noqa: BLE001 — one analyzer must not kill the run
            log.exception("analyzer %s crashed", az.name)
            status[az.name] = f"error:{type(exc).__name__}"
            continue

        findings.extend(produced)
        status[az.name] = _status_from_findings(produced)

        if az.name == "ai_authorship":
            authorship = _lift_authorship(produced)

    # Low OCR quality must not pass as certainty: de-weight downstream findings + note it.
    _apply_ocr_confidence(artifact, findings, config)
    return findings, status, authorship


def _ocr_damping(conf: float, config: Config) -> float:
    """1.0 for good OCR; linearly down to ``confidence_floor`` as confidence -> 0. Never boosts."""
    hi = config.ocr.low_ocr_threshold
    floor = config.ocr.confidence_floor
    if conf >= hi:
        return 1.0
    return floor + (1.0 - floor) * (conf / hi if hi > 0 else 1.0)


def _apply_ocr_confidence(artifact: EmailArtifact, findings: list[Finding], config: Config) -> None:
    """When the artifact came from low-confidence OCR, dampen finding confidence and flag it.

    Centralised here (not per-analyzer) and gated on ``image_sha256`` so email/text/URL artifacts
    are never touched. Because the risk engine multiplies by ``finding.confidence``, lowering it
    automatically lowers the score — no scoring-code change needed.
    """
    if artifact.image_sha256 is None or artifact.ocr_confidence is None:
        return
    conf = artifact.ocr_confidence
    damp = _ocr_damping(conf, config)
    if damp < 1.0:
        for f in findings:
            sev = f.severity if isinstance(f.severity, str) else f.severity.value
            if sev != "info":
                f.confidence = round(f.confidence * damp, 4)
    if conf < config.ocr.low_ocr_threshold:
        findings.append(Finding(
            id="OCR_LOW_CONFIDENCE", analyzer="ocr_ingest", category=Category.OTHER,
            severity=Severity.INFO,
            title="Low OCR quality — result may be unreliable",
            description=(
                f"Mean OCR confidence was {conf:.2f}; the extracted text may contain errors and "
                "downstream signals have been de-weighted. Verify the original manually."
            ),
            evidence={"ocr_confidence": round(conf, 3), "ocr_engine": artifact.ocr_engine,
                      "damping": round(damp, 3)},
            confidence=1.0, tags=["ocr", "quality"],
        ))


def _status_from_findings(findings) -> str:
    """'ok', or 'degraded:<reason>' if the analyzer emitted a skip/degrade note."""
    for f in findings:
        if "SKIPPED" in f.id or "DEGRADED" in f.id or "REVALIDATION_SKIPPED" in f.id:
            return "degraded:" + f.id
    return "ok"


def _lift_authorship(findings) -> Optional[AuthorshipResult]:
    for f in findings:
        payload = f.evidence.get("authorship") if isinstance(f.evidence, dict) else None
        if payload:
            try:
                return AuthorshipResult.model_validate(payload)
            except Exception:  # noqa: BLE001
                return None
    return None
