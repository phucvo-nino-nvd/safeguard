"""Detectors: run every enabled analyzer over an artifact -> findings + per-analyzer status.

Ported from the first half of ``scop3/pipeline.py``. Analyzers run in a fixed order, each in its
own try/except so one misbehaving analyzer can never sink the whole analysis. Whatever happened
to each analyzer (ran, skipped, degraded, errored) is recorded in the returned status dict so a
report can be honest about coverage. Scoring lives in ``assessor``.

``detect_transaction`` is the case-level half: deterministic rules over the extractor's grounded
``TransactionFacts`` (second-hand purchase risks that only show up across evidence). Each finding
cites the facts — and therefore the evidence id + quote — it was raised on.
"""

from __future__ import annotations

import re
from typing import Optional, Sequence

from core.config import Config
from core.logging import get_logger
from core.textutils import fold_vi, match_phrases
from detectors.analyzers.ai_authorship import AiAuthorshipAnalyzer
from detectors.analyzers.attachment_analyzer import AttachmentAnalyzer
from detectors.analyzers.base import BaseAnalyzer
from detectors.analyzers.content_nlp import ContentNlpAnalyzer
from detectors.analyzers.header_forensics import HeaderForensicsAnalyzer
from detectors.analyzers.platform_verify import PlatformVerifyAnalyzer
from detectors.analyzers.scam_patterns import ScamPatternsAnalyzer
from detectors.analyzers.threat_intel import ThreatIntelAnalyzer
from detectors.analyzers.url_analyzer import UrlAnalyzer
from detectors.analyzers.web_live import WebLiveAnalyzer
from detectors.schema import AuthorshipResult, Category, Finding, Severity
from extractor.schema import Fact, TransactionFacts
from intake.schema import EmailArtifact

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


# --------------------------------------------------------------------------- #
# Case-level transaction rules over TransactionFacts (unaccented lexicons, see fold_vi)
# --------------------------------------------------------------------------- #
def _rx(*patterns: str) -> list[re.Pattern[str]]:
    return [re.compile(p, re.IGNORECASE) for p in patterns]


_OTP = _rx(r"\botp\b", r"\bma\s+(?:xac\s+thuc|xac\s+nhan|bao\s+mat|giao\s+dich|kich\s+hoat|pin)\b",
           r"\bmat\s+khau\b", r"\bone[-\s]?time\s+(?:code|password)\b")
_PREPAY = _rx(r"\b(?:dat|tien)\s+coc\b", r"\bcoc\s+(?:truoc|giu)\b", r"\bchuyen\s+(?:khoan\s+|tien\s+)?truoc\b",
              r"\bck\s+truoc\b", r"\bthanh\s+toan\s+truoc\b", r"\b(?:pay|deposit)\s+(?:first|upfront|in\s+advance)\b")
_SAFE_PAYMENT = _rx(r"\bcod\b", r"\bnhan\s+hang\s+(?:roi\s+)?(?:moi\s+)?(?:tra|thanh\s+toan)\b",
                    r"\bgap\s+(?:truc\s+tiep|mat)\b", r"\b(?:xem|kiem\s+tra)\s+(?:may|hang)\s+truc\s+tiep\b",
                    r"\bgiao\s+dich\s+truc\s+tiep\b", r"\bcash\s+on\s+delivery\b", r"\bin\s+person\b")
_AVOID_MEETING = _rx(r"\b(?:dang\s+)?o\s+xa\b", r"\bkhong\s+(?:the\s+)?gap\s+(?:duoc|truc\s+tiep|mat)\b",
                     r"\bchi\s+(?:ship|gui\s+hang|giao\s+qua)\b", r"\b(?:di\s+cong\s+tac|o\s+nuoc\s+ngoai)\b",
                     r"\bkhong\s+(?:cho\s+)?xem\s+(?:may|hang)\b", r"\bcan'?t\s+meet\b", r"\bshipping\s+only\b")
_OFF_PLATFORM = _rx(r"\b(?:qua|sang|ib|inbox|nhan\s+tin|lien\s+he)\s+(?:qua\s+)?(?:zalo|telegram|facebook|fb|messenger)\b",
                    r"\bngoai\s+(?:san|app)\b", r"\bkhong\s+(?:qua|dung)\s+(?:san|shopee|lazada|cho\s+tot)\b",
                    r"\bhuy\s+don\b", r"\boutside\s+(?:the\s+)?(?:platform|app)\b")
_PRESSURE = _rx(r"\bkeo\s+(?:mat|het|nguoi\s+khac)\b", r"\bchot\s+(?:nhanh|ngay|lien)\b", r"\bnhanh\s+(?:len|tay)\b",
                r"\b(?:chi|con)\s+giu\s+(?:may\s+|hang\s+)?(?:den\s+|toi\s+|trong\s+)?(?:hom\s+nay|toi\s+nay|\d+\s*(?:h|gio|phut|tieng))\b",
                r"\bnhieu\s+nguoi\s+(?:hoi|dang\s+hoi|muon\s+mua)\b")

HIGH_DEPOSIT_RATIO = 0.3


def _hits(facts: list[Optional[Fact]], patterns) -> list[Fact]:
    return [f for f in facts if f is not None and match_phrases(f"{f.value} {f.quote}", patterns)]


def _cite(*facts: Fact) -> list[dict]:
    return [{"value": f.value, "source": f.source, "quote": f.quote} for f in facts]


def _txn(id: str, severity: Severity, title: str, description: str, facts: list[Fact], *,
         confidence: float, recommendation: str, **evidence) -> Finding:
    return Finding(id=id, analyzer="transaction", category=Category.SCAM, severity=severity,
                   title=title, description=description, evidence={"facts": _cite(*facts), **evidence},
                   confidence=confidence, recommendation=recommendation, tags=["transaction"])


def _names_match(holder: str, seller: str) -> bool:
    """Vietnamese given name is the LAST token ('NGUYEN VAN BINH'); sellers often write 'Bình Nguyễn'.
    ponytail: given-name overlap only — nicknames / shop names read as a mismatch (hence MEDIUM, 0.5)."""
    h = re.findall(r"[a-z]+", fold_vi(holder)[0].lower())
    s = re.findall(r"[a-z]+", fold_vi(seller)[0].lower())
    return bool(h and s) and (h[-1] in s or s[-1] in h)


def detect_transaction(facts: TransactionFacts) -> list[Finding]:
    """Second-hand purchase risk rules over grounded facts. Missing facts raise nothing here —
    deciding that "not enough evidence" is NOT "safe" is the assessor's job."""
    out: list[Finding] = []
    seller_said = facts.seller_requests + facts.seller_claims

    otp = _hits(facts.seller_requests, _OTP)
    if otp:
        out.append(_txn("TXN_OTP_REQUEST", Severity.CRITICAL, "Seller asks for an OTP / password",
                        "Buying an item never requires the buyer's one-time code or password; sharing it "
                        "hands over the bank or account.", otp, confidence=0.9,
                        recommendation="Never send OTP codes or passwords to a seller. Stop the transaction."))

    prepay = ([facts.deposit] if facts.deposit else []) + _hits(facts.seller_requests + [facts.payment_method], _PREPAY)
    safe = _hits([facts.payment_method] + facts.seller_requests, _SAFE_PAYMENT)
    avoid = _hits(seller_said + [facts.payment_method], _AVOID_MEETING)
    if prepay:
        sev = Severity.MEDIUM if safe else Severity.HIGH
        out.append(_txn("TXN_DEPOSIT_BEFORE_INSPECTION", sev, "Pay / deposit before seeing the item",
                        "The seller wants money before the buyer can inspect the item"
                        + (" (a deposit even with COD/meeting is still a common 'phí giữ hàng' trick)." if safe
                           else " and offers no COD or in-person handover — the core deposit-scam script."),
                        prepay + safe, confidence=0.6 if safe else 0.8,
                        recommendation="Only pay after inspecting the item in person or via COD with inspection."))
    if avoid:
        out.append(_txn("TXN_AVOIDS_MEETING", Severity.HIGH if prepay else Severity.MEDIUM,
                        "Seller avoids meeting / inspection",
                        "The seller says they cannot meet or let you see the item"
                        + (" while asking for money first." if prepay else "."),
                        avoid, confidence=0.7,
                        recommendation="Insist on inspecting the item (in person, video call with a fresh "
                                       "detail, or COD with inspection) before any payment."))

    if facts.deposit_vnd and facts.asking_price_vnd and facts.deposit_vnd > HIGH_DEPOSIT_RATIO * facts.asking_price_vnd:
        ratio = facts.deposit_vnd / facts.asking_price_vnd
        out.append(_txn("TXN_HIGH_DEPOSIT_RATIO", Severity.MEDIUM, f"Deposit is {ratio:.0%} of the price",
                        f"A deposit above {HIGH_DEPOSIT_RATIO:.0%} of the asking price is unusual for a "
                        "second-hand sale.", [f for f in (facts.deposit, facts.asking_price) if f],
                        confidence=0.7, recommendation="Do not pay a large deposit; negotiate payment on handover.",
                        deposit_vnd=facts.deposit_vnd, asking_price_vnd=facts.asking_price_vnd,
                        ratio=round(ratio, 3)))

    if facts.account_holder and facts.seller_name and not _names_match(facts.account_holder.value,
                                                                         facts.seller_name.value):
        out.append(_txn("TXN_ACCOUNT_NAME_MISMATCH", Severity.MEDIUM,
                        "Receiving account name differs from the seller's name",
                        "Money would go to an account under another name — possibly a rented/mule account "
                        "(it can also be a relative's).", [facts.account_holder, facts.seller_name],
                        confidence=0.5,
                        recommendation="Ask why the account is under another name; verify the account holder."))

    off = _hits(facts.seller_requests, _OFF_PLATFORM)
    if off:
        out.append(_txn("TXN_OFF_PLATFORM", Severity.MEDIUM, "Seller moves the deal off the platform",
                        "Moving to Zalo/Telegram or paying outside the marketplace removes its buyer protection.",
                        off, confidence=0.7,
                        recommendation="Keep the conversation and the payment on the marketplace."))

    pressure = _hits(seller_said, _PRESSURE)
    if pressure:
        out.append(_txn("TXN_PRESSURE", Severity.LOW, "Time pressure",
                        "The seller pushes for a quick decision ('kẻo người khác mua', 'chốt nhanh').",
                        pressure, confidence=0.6,
                        recommendation="Take your time; a genuine seller can wait for you to verify."))
    return out
