from __future__ import annotations

from typing import Optional, Sequence

from common import config as settings
from common.config import Config
from common.schema import AnalysisResult, EmailArtifact, Finding, Severity, SourceType
from phases.investigator.tools.risk_detection.iocs import extract_iocs
from common.tools.base import BaseAnalyzer
from common.tools.platform_verify import PlatformVerifyAnalyzer
from phases.investigator.tools.risk_detection.scam_patterns import ScamPatternsAnalyzer
from phases.investigator.tools.risk_detection.threat_intel import ThreatIntelAnalyzer
from phases.investigator.tools.risk_detection.url_analyzer import UrlAnalyzer
from common.tools.web_live import WebLiveAnalyzer


ANALYZER_CLASSES: tuple[type[BaseAnalyzer], ...] = (
    UrlAnalyzer,
    ScamPatternsAnalyzer,
    PlatformVerifyAnalyzer,
    WebLiveAnalyzer,
    ThreatIntelAnalyzer,
)


def detect(
    artifact: EmailArtifact,
    config: Config,
    analyzers: Optional[Sequence[BaseAnalyzer]] = None,
) -> tuple[list[Finding], dict[str, str]]:
    analyzers = list(analyzers) if analyzers is not None else [cls() for cls in ANALYZER_CLASSES]

    findings: list[Finding] = []
    status: dict[str, str] = {}

    for az in analyzers:
        if not az.is_enabled(config):
            status[az.name] = "skipped:disabled"
            continue
        try:
            produced = list(az.analyze(artifact, config) or [])
        except Exception as exc:  # noqa: BLE001 — one analyzer must not kill the run
            status[az.name] = f"error:{type(exc).__name__}"
            continue

        findings.extend(produced)
        status[az.name] = _status_from_findings(produced)

    _apply_ocr_confidence(artifact, findings, config)
    return findings, status


def _apply_ocr_confidence(artifact: EmailArtifact, findings: list[Finding], config: Config) -> None:
    if artifact.image_sha256 is None or artifact.ocr_confidence is None:
        return
    conf = artifact.ocr_confidence
    hi = config.ocr.low_ocr_threshold
    floor = config.ocr.confidence_floor
    damp = 1.0 if conf >= hi else floor + (1.0 - floor) * (conf / hi if hi > 0 else 1.0)
    if damp < 1.0:
        for f in findings:
            if f.severity != Severity.INFO:
                f.confidence = round(f.confidence * damp, 4)
    if conf < hi:
        findings.append(Finding(
            id="OCR_LOW_CONFIDENCE", analyzer="ocr_ingest",
            severity=Severity.INFO,
            title="Chữ trong ảnh đọc không rõ, kết quả có thể chưa chính xác",
            description=(
                f"Độ tin cậy trung bình khi đọc chữ là {conf:.2f}; chữ trích ra có thể sai và các dấu hiệu liên quan đã được giảm trọng số. Hãy tự xem lại ảnh gốc."
            ),
            evidence={"ocr_confidence": round(conf, 3), "ocr_engine": artifact.ocr_engine,
                      "damping": round(damp, 3)},
            confidence=1.0,
        ))


def _status_from_findings(findings) -> str:
    for f in findings:
        if "SKIPPED" in f.id or "DEGRADED" in f.id:
            return "degraded:" + f.id
    return "ok"


def analyze_artifact(artifact: EmailArtifact, config: Optional[Config] = None) -> AnalysisResult:
    config = config or settings.effective()
    findings, status = detect(artifact, config)
    return AnalysisResult(findings=findings, analyzer_status=status, iocs=extract_iocs(artifact, findings))


def analyze_local(artifact: EmailArtifact, config: Config) -> AnalysisResult:
    """Build highlights without any live reputation checks."""
    local = config.model_copy(deep=True)
    local.assistant.allow_web_search = False
    result = analyze_artifact(artifact, local)
    result.local_only = True
    return result


def analyze_upload(artifact: EmailArtifact, config: Config) -> AnalysisResult:
    # Chat contacts are assigned to speakers during extraction, after upload.
    if artifact.source_type in (SourceType.CHAT, SourceType.AUDIO) and artifact.phones:
        artifact = artifact.model_copy(update={"phones": []})
    return analyze_local(artifact, config)


def analyze_bytes(raw: bytes, config: Optional[Config] = None) -> tuple[EmailArtifact, AnalysisResult]:
    from phases.extractor.main import parse_bytes

    artifact = parse_bytes(raw)
    return artifact, analyze_artifact(artifact, config)
