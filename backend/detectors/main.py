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
from datetime import date, datetime, timezone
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
from intake.vietqr import format_vietqr_line, format_vnd

log = get_logger("detectors")


def _rx(*patterns: str) -> list[re.Pattern[str]]:
    return [re.compile(p, re.IGNORECASE) for p in patterns]


_OTP = _rx(r"\botp\b", r"\bma\s+(?:xac\s+thuc|xac\s+nhan|bao\s+mat|giao\s+dich|kich\s+hoat|pin)\b",
           r"\bmat\s+khau\b", r"\bone[-\s]?time\s+(?:code|password)\b")
_PREPAY = _rx(r"\b(?:dat|tien)\s+coc\b", r"\bcoc\s+(?:truoc|trc|giu)\b", r"\bchuyen\s+(?:khoan\s+|tien\s+)?(?:truoc|trc)\b",
              r"\bck\s+(?:truoc|trc)\b", r"\bthanh\s+toan\s+(?:truoc|trc)\b", r"\b(?:pay|deposit)\s+(?:first|upfront|in\s+advance)\b")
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


def detect(
    artifact: EmailArtifact,
    config: Config,
    analyzers: Optional[Sequence[BaseAnalyzer]] = None,
) -> tuple[list[Finding], dict[str, str], Optional[AuthorshipResult]]:
    """Run every enabled analyzer -> (findings, analyzer_status, authorship)."""
    analyzers = list(analyzers) if analyzers is not None else [cls() for cls in ANALYZER_CLASSES]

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


def _apply_ocr_confidence(artifact: EmailArtifact, findings: list[Finding], config: Config) -> None:
    """When the artifact came from low-confidence OCR, dampen finding confidence and flag it.

    Centralised here (not per-analyzer) and gated on ``image_sha256`` so email/text/URL artifacts
    are never touched. Because the risk engine multiplies by ``finding.confidence``, lowering it
    automatically lowers the score — no scoring-code change needed.
    """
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
        if "SKIPPED" in f.id or "DEGRADED" in f.id:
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


_COUNT_MULT = re.compile(r"(\d+(?:[.,]\d+)?)\s*(k|nghin|ngan|m|tr|trieu)\b")
_COUNT_PLAIN = re.compile(r"(\d+(?:[.,]\d{3})+|\d+)")
_DMY_DATE = re.compile(r"\b(\d{1,2})[/\-.](\d{1,2})[/\-.](\d{4})\b")
_VI_DMY_DATE = re.compile(r"\b(?:ngay\s+)?(\d{1,2})\s+thang\s+(\d{1,2})(?:\s*,?\s*(?:nam\s+)?)(\d{4})\b")
_MY_DATE = re.compile(r"\b(?:thang\s+)?(\d{1,2})\s*(?:[/\-,]|nam\s+)\s*(\d{4})\b")
_YEAR_ONLY = re.compile(r"\b(19\d{2}|20\d{2})\b")
_REL_ZERO = re.compile(r"\b(?:vua\s+tao|moi\s+tao|hom\s+nay|just\s+created)\b")
_REL_AGE = re.compile(r"\b(\d+)\s*(ngay|days?|tuan|weeks?|thang|months?|nam|years?)\b")
_LOW_TRUST_BADGE = re.compile(
    r"(?:\b(?:tai\s+khoan\s+moi|nick\s+moi|moi\s+tham\s+gia|moi\s+tao|"
    r"khoa\s+trang\s+ca\s+nhan|locked\s+profile|khong\s+co\s+bai\s+viet|"
    r"chua\s+xac\s+thuc|it\s+tuong\s+tac)\b|"
    r"\b0\s*(?:bai\s+viet|ban\s+be|nguoi\s+theo\s+doi|followers?|posts?)\b)",
    re.IGNORECASE,
)
_ZERO_POSTS = re.compile(
    r"(?:\b0\s*(?:bai\s+viet|bai|posts?)\b|\bkhong\s+co\s+bai\s+viet\b|\bchua\s+co\s+bai\b)",
    re.IGNORECASE,
)


def _parse_members_count(text: str) -> Optional[int]:
    """Parse member/follower counts such as '120 thành viên', '1.200', or '1,5k'."""
    s = fold_vi(text or "")[0].lower()
    if m := _COUNT_MULT.search(s):
        num = float(m.group(1).replace(",", "."))
        mult = 1_000_000 if m.group(2) in ("m", "tr", "trieu") else 1_000
        return round(num * mult)
    if m := _COUNT_PLAIN.search(s):
        return int(re.sub(r"[.,]", "", m.group(1)))
    return None


def _parse_channel_age_days(text: str, *, today: Optional[date] = None) -> Optional[int]:
    """Parse absolute or relative creation/join dates into age in days."""
    today = today or datetime.now(timezone.utc).date()
    s = fold_vi(text or "")[0].lower()
    if _REL_ZERO.search(s):
        return 0
    parsed: Optional[date] = None
    try:
        if m := (_DMY_DATE.search(s) or _VI_DMY_DATE.search(s)):
            parsed = date(int(m.group(3)), int(m.group(2)), int(m.group(1)))
        elif m := _REL_AGE.search(s):
            n, unit = int(m.group(1)), m.group(2)
            mult = 1 if unit.startswith("ngay") or unit.startswith("day") else (
                7 if unit.startswith("tuan") or unit.startswith("week") else (
                    30 if unit.startswith("thang") or unit.startswith("month") else 365
                )
            )
            return n * mult
        elif m := _MY_DATE.search(s):
            parsed = date(int(m.group(2)), int(m.group(1)), 1)
        elif m := _YEAR_ONLY.search(s):
            year = int(m.group(1))
            if year >= today.year:
                return None
            parsed = date(year, 1, 1)
    except ValueError:
        return None
    if parsed is None:
        return None
    return max(0, (today - parsed).days)


def _detect_channel_trust(facts: TransactionFacts, *, today: Optional[date] = None) -> list[Finding]:
    """Flag new, low-activity, or small seller channels/profiles/groups."""
    ch = facts.channel_profile
    if ch is None:
        return []
    reasons_vi: list[str] = []
    cite: list[Fact] = []

    members = (
        _parse_members_count(f"{ch.members_count.value} {ch.members_count.quote}")
        if ch.members_count else None
    )
    age_days = (
        _parse_channel_age_days(
            f"{ch.created_or_active_since.value} {ch.created_or_active_since.quote}",
            today=today,
        )
        if ch.created_or_active_since else None
    )

    if ch.channel_kind == "fb_group":
        if members is not None and members < 500:
            reasons_vi.append(f"nhóm ít thành viên ({members})")
            cite.append(ch.members_count)
        if age_days is not None and age_days < 90:
            reasons_vi.append(f"nhóm mới lập ({age_days} ngày)")
            cite.append(ch.created_or_active_since)
        if ch.posts_per_day and _ZERO_POSTS.search(
            fold_vi(f"{ch.posts_per_day.value} {ch.posts_per_day.quote}")[0].lower()
        ):
            reasons_vi.append("nhóm không có bài viết / tương tác")
            cite.append(ch.posts_per_day)
    else:
        if age_days is not None and age_days < 90:
            reasons_vi.append(f"tài khoản/trang mới tạo ({age_days} ngày)")
            cite.append(ch.created_or_active_since)
        if members is not None and members < 50:
            reasons_vi.append(f"ít bạn bè/người theo dõi ({members})")
            cite.append(ch.members_count)

    bad_badges = [
        b for b in ch.badges
        if _LOW_TRUST_BADGE.search(fold_vi(f"{b.value} {b.quote}")[0].lower())
    ]
    if bad_badges:
        reasons_vi.append(", ".join(b.value for b in bad_badges))
        cite.extend(bad_badges)

    if not reasons_vi:
        return []
    if ch.name:
        cite = [ch.name, *cite]
    sev = Severity.MEDIUM if len(reasons_vi) >= 2 else Severity.LOW
    conf = 0.65 if len(reasons_vi) >= 2 else 0.55
    return [_txn(
        "CHANNEL_LOW_TRUST",
        sev,
        "Kênh / tài khoản bán hàng có độ tin cậy thấp",
        f"Phát hiện dấu hiệu kênh bán hàng kém tin cậy: {'; '.join(reasons_vi)}.",
        cite,
        confidence=conf,
        recommendation="Kiểm tra kỹ lịch sử hoạt động, đánh giá độc lập và chỉ giao dịch COD đồng kiểm hoặc gặp trực tiếp.",
        channel_kind=ch.channel_kind,
        reasons=reasons_vi,
    )]


def detect_transaction(facts: TransactionFacts, vietqrs: Optional[list[dict]] = None) -> list[Finding]:
    """Second-hand purchase risk rules over grounded facts. Missing facts raise nothing here —
    deciding that "not enough evidence" is NOT "safe" is the assessor's job."""
    out: list[Finding] = []
    seller_said = facts.seller_requests + facts.seller_claims

    otp = _hits(facts.seller_requests, _OTP)
    if otp:
        out.append(_txn("TXN_OTP_REQUEST", Severity.CRITICAL, "Người bán xin mã OTP / mật khẩu",
                        "Mua hàng không bao giờ cần mã OTP hay mật khẩu của người mua; đưa ra là mất tài khoản.", otp, confidence=0.9,
                        recommendation="Không gửi OTP hay mật khẩu cho người bán. Dừng giao dịch."))

    prepay = ([facts.deposit] if facts.deposit else []) + _hits(facts.seller_requests + [facts.payment_method], _PREPAY)
    safe = _hits([facts.payment_method] + facts.seller_requests, _SAFE_PAYMENT)
    avoid = _hits(seller_said + [facts.payment_method], _AVOID_MEETING)
    if prepay:
        sev = Severity.MEDIUM if safe else Severity.HIGH
        out.append(_txn("TXN_DEPOSIT_BEFORE_INSPECTION", sev, "Đòi cọc trước khi xem hàng",
                        "Người bán đòi tiền trước khi bạn xem hàng"
                        + (" — dù có COD/gặp mặt, cọc 'giữ hàng' vẫn là chiêu quen thuộc." if safe
                           else ", không COD, không gặp mặt — đúng kịch bản lừa cọc."),
                        prepay + safe, confidence=0.6 if safe else 0.8,
                        recommendation="Chỉ trả tiền sau khi xem hàng tận nơi hoặc nhận COD có kiểm hàng."))
    if avoid:
        out.append(_txn("TXN_AVOIDS_MEETING", Severity.HIGH if prepay else Severity.MEDIUM,
                        "Người bán né gặp mặt / xem hàng",
                        "Người bán nói không gặp được hoặc không cho xem hàng"
                        + (" mà vẫn đòi tiền trước." if prepay else "."),
                        avoid, confidence=0.7,
                        recommendation="Đòi xem hàng (gặp trực tiếp, gọi video, hoặc COD có kiểm hàng) trước khi trả tiền."))

    if facts.deposit_vnd and facts.asking_price_vnd and facts.deposit_vnd > HIGH_DEPOSIT_RATIO * facts.asking_price_vnd:
        ratio = facts.deposit_vnd / facts.asking_price_vnd
        out.append(_txn("TXN_HIGH_DEPOSIT_RATIO", Severity.MEDIUM, f"Tiền cọc bằng {ratio:.0%} giá bán",
                        f"Cọc trên {HIGH_DEPOSIT_RATIO:.0%} giá bán là bất thường với hàng cũ.", [f for f in (facts.deposit, facts.asking_price) if f],
                        confidence=0.7, recommendation="Đừng cọc nhiều; thoả thuận trả tiền khi nhận hàng.",
                        deposit_vnd=facts.deposit_vnd, asking_price_vnd=facts.asking_price_vnd,
                        ratio=round(ratio, 3)))

    if facts.account_holder and facts.seller_name and not _names_match(facts.account_holder.value,
                                                                         facts.seller_name.value):
        out.append(_txn("TXN_ACCOUNT_NAME_MISMATCH", Severity.MEDIUM,
                        "Tên chủ tài khoản khác tên người bán",
                        "Tiền sẽ vào tài khoản đứng tên người khác — có thể là tài khoản thuê, cũng có thể là người nhà.", [facts.account_holder, facts.seller_name],
                        confidence=0.5,
                        recommendation="Hỏi vì sao tài khoản đứng tên người khác và kiểm tra chủ tài khoản."))

    off = _hits(facts.seller_requests, _OFF_PLATFORM)
    if off:
        out.append(_txn("TXN_OFF_PLATFORM", Severity.MEDIUM, "Người bán kéo giao dịch ra ngoài sàn",
                        "Chuyển sang Zalo/Telegram hay trả tiền ngoài sàn là mất bảo vệ người mua.",
                        off, confidence=0.7,
                        recommendation="Giữ trao đổi và thanh toán trên sàn."))

    pressure = _hits(seller_said, _PRESSURE)
    if pressure:
        out.append(_txn("TXN_PRESSURE", Severity.LOW, "Hối thúc chốt nhanh",
                        "Người bán ép quyết định gấp ('kẻo người khác mua', 'chốt nhanh').",
                        pressure, confidence=0.6,
                        recommendation="Cứ từ từ; người bán thật sẽ chờ bạn kiểm tra."))

    if vietqrs:
        expected_fact = facts.deposit if facts.deposit_vnd else (facts.asking_price if facts.asking_price_vnd else None)
        expected_vnd = facts.deposit_vnd or facts.asking_price_vnd
        fact_acct_digits = re.sub(r"\D", "", facts.bank_account_number.value) if facts.bank_account_number else ""
        for qr in vietqrs:
            qr_src = qr.get("_source") or "vietqr"
            qr_quote = qr.get("_quote") or format_vietqr_line(qr)
            qr_amt = qr.get("amount_vnd")
            if qr_amt and expected_vnd and qr_amt > expected_vnd:
                cite = ([expected_fact] if expected_fact is not None else []) + [
                    Fact(value=format_vnd(qr_amt), source=qr_src, quote=qr_quote)
                ]
                out.append(_txn(
                    "TXN_VIETQR_AMOUNT_MISMATCH", Severity.HIGH,
                    "Số tiền trong mã VietQR cao hơn thoả thuận",
                    f"Mã QR nhúng số tiền {format_vnd(qr_amt)}, cao hơn mức thoả thuận {format_vnd(expected_vnd)}.",
                    cite, confidence=0.85,
                    recommendation="Không quét mã QR có số tiền cao hơn thoả thuận; kiểm tra kỹ số tiền trước khi chuyển.",
                    qr_amount_vnd=qr_amt, expected_vnd=expected_vnd,
                ))
            qr_acct = qr.get("account_number")
            if fact_acct_digits and qr_acct:
                qr_digits = re.sub(r"\D", "", str(qr_acct))
                if qr_digits and fact_acct_digits != qr_digits:
                    out.append(_txn(
                        "TXN_VIETQR_ACCOUNT_MISMATCH", Severity.MEDIUM,
                        "Số tài khoản trong mã VietQR khác với tin nhắn",
                        f"Tin nhắn ghi STK {facts.bank_account_number.value} nhưng mã VietQR chuyển tới STK {qr_acct}.",
                        [facts.bank_account_number, Fact(value=str(qr_acct), source=qr_src, quote=qr_quote)],
                        confidence=0.7,
                        recommendation="Kiểm tra lại lý do số tài khoản QR khác với số tài khoản đã nhắn trước khi chuyển.",
                    ))
    out.extend(_detect_channel_trust(facts))
    return out
