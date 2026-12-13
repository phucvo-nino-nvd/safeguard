from __future__ import annotations

import re
from datetime import date, datetime, timezone
from typing import Optional, Sequence

from common.config import Config
from common.textutils import compile_patterns as _rx
from common.textutils import fold_vi, match_phrases
from common.tools.base import BaseAnalyzer
from common.tools.platform_verify import PlatformVerifyAnalyzer
from phases.risk_detection.scam_patterns import ScamPatternsAnalyzer
from phases.risk_detection.threat_intel import ThreatIntelAnalyzer
from phases.risk_detection.url_analyzer import UrlAnalyzer
from common.tools.web_live import WebLiveAnalyzer
from common.schema import Check, Finding, Severity
from common.schema import Fact, TransactionFacts
from common.schema import EmailArtifact
from common.vietqr import format_vietqr_line, format_vnd
from phases.extractor.main import CATEGORY_VI, RISKY_CATEGORIES


_SECRET = r"(?:\botp\b|\bma\s+(?:xac\s+thuc|xac\s+nhan|bao\s+mat|kich\s+hoat|pin)\b|\bmat\s+khau\b|\bone[-\s]?time\s+(?:code|password)\b)"
_OTP = _rx(rf"\b(?:gui|doc|bao|chup|dua|cung\s+cap|chia\s+se|tiet\s+lo|nhan\s+(?:em|minh|cho)|cho\s+(?:em|minh|shop|anh|chi|ben\s+em))\b.{{0,40}}?{_SECRET}",
           rf"{_SECRET}.{{0,25}}\b(?:cho\s+(?:em|minh|shop|ben\s+em|toi)|qua\s+(?:zalo|tin\s+nhan|messenger))\b",
           r"\b(?:send|tell|share|give)\b.{0,30}\b(?:otp|one[-\s]?time\s+(?:code|password)|password)\b")
_CLAUSE = re.compile(r"[.!?;,\n]|\b(?:nhung|tuy nhien|but)\b")
_OTP_NOTICE = re.compile(
    r"\b(?:thong|dam|canh|no|may|he thong) bao\b"
    r"|\b(?:dat lai|khoi phuc|quen|doi) mat khau\b"
    r"|\b(?:toi|chung ta|he thong|ngan hang|ben em) (?:co the )?(?:thu )?gui\b"
    r"|\b(?:da|vua|se) gui\b")
_OTP_WARNING = re.compile(
    r"\b(?:(?:khong|ko|dung|chang)(?:\s+(?:bao gio|duoc|nen|can|yeu cau|de nghi|chia se|quy khach|ban))*"
    r"|never|do not|don't|(?:mat tien|mat tai khoan|lo thong tin).{0,40}\bneu)"
    r"\s+(?:gui|doc|bao|chup|dua|cung cap|chia se|tiet lo|cho|send|tell|share|give)\b")
_PREPAY = _rx(r"\b(?:dat|tien)\s+coc\b", r"\bcoc\s+(?:truoc|trc|giu)\b", r"\bchuyen\s+(?:khoan\s+|tien\s+)?(?:truoc|trc)\b",
              r"\bck\s+(?:truoc|trc)\b", r"\bthanh\s+toan\s+(?:truoc|trc)\b", r"\b(?:pay|deposit)\s+(?:first|upfront|in\s+advance)\b")
_PAY_TO_RECEIVE = _rx(
    r"\b(?:chuyen|nap|dong|gui)\b.{0,60}?\b(?:de|roi|moi|thi)\s+(?:(?:duoc|se)\s+)?(?:nhan\s+lai\s+(?:tien|ca\s+goc|goc|von|hoa\s+hong|loi\s+nhuan|so\s+tien|\d)|nhan\s+(?:hoa\s+hong|thuong|tien\s+lai|loi\s+nhuan)"
    r"|rut\s+(?:tien|duoc|ve)|hoan\s+(?:lai|tien)|mo\s+khoa|giai\s+ngan|xem\s+(?:phan\s+)?loi\s+nhuan)\b",
)
_SHIPPER = _rx(r"\b(?:shipper|buu\s+ta|nhan\s+vien\s+giao\s+hang|ben\s+giao\s+hang)\b")
_NOT_IN_HAND = _rx(r"\b(?:gui|de|bo|giao)\s+(?:goi\s+hang\s+|hang\s+|don\s+(?:hang\s+)?)?(?:o|tai|cho)\s+(?:cho\s+(?:cu|quen)|diem\s+quen|(?:quay\s+)?bao\s+ve"
                   r"|(?:quay\s+)?le\s+tan|cong|hang\s+xom|nha\s+ben\s+canh|nguoi\s+(?:nha|quen))\b")
_TRANSFER = _rx(r"\bchuyen\s+(?:khoan|tien)\b", r"\bck\b", r"\bstk\b", r"\bso\s+tai\s+khoan\b")
_SAFE_PAYMENT = _rx(r"\bcod\b", r"\bnhan\s+hang\s+(?:roi\s+)?(?:moi\s+)?(?:tra|thanh\s+toan)\b",
                    r"\bgap\s+(?:truc\s+tiep|mat)\b", r"\b(?:xem|kiem\s+tra)\s+(?:may|hang)\s+truc\s+tiep\b",
                    r"\bgiao\s+dich\s+truc\s+tiep\b", r"\bcash\s+on\s+delivery\b", r"\bin\s+person\b")
_AVOID_MEETING = _rx(r"\b(?:dang\s+)?o\s+xa\b", r"\bkhong\s+(?:the\s+)?gap\s+(?:duoc|truc\s+tiep|mat)\b",
                     r"\bchi\s+(?:ship|gui\s+hang|giao\s+qua)\b", r"\b(?:di\s+cong\s+tac|o\s+nuoc\s+ngoai)\b",
                     r"\bkhong\s+(?:cho\s+)?xem\s+(?:may|hang)\b",
                     r"\bkhong\s+(?:cho\s+|the\s+)?(?:qua|den|ghe|ra|toi)\s+(?:shop|cua\s+hang|tiem)\b",
                     r"\bcan'?t\s+meet\b", r"\bshipping\s+only\b")
_OFF_PLATFORM = _rx(r"\b(?:qua|sang|ib|inbox|nhan\s+tin|lien\s+he)\s+(?:qua\s+)?(?:zalo|telegram|facebook|fb|messenger)\b",
                    r"\bngoai\s+(?:san|app)\b", r"\bkhong\s+(?:qua|dung)\s+(?:san|shopee|lazada|cho\s+tot)\b",
                    r"\bhuy\s+don\b", r"\boutside\s+(?:the\s+)?(?:platform|app)\b")
_PRESSURE = _rx(r"\bkeo\s+(?:mat|het|nguoi\s+khac)\b", r"\bchot\s+(?:nhanh|ngay|lien)\b", r"\bnhanh\s+(?:len|tay)\b",
                r"\b(?:chi|con)\s+giu\s+(?:may\s+|hang\s+)?(?:den\s+|toi\s+|trong\s+)?(?:hom\s+nay|toi\s+nay|\d+\s*(?:h|gio|phut|tieng))\b",
                r"\bnhieu\s+nguoi\s+(?:hoi|dang\s+hoi|muon\s+mua)\b")
_EVADES_VERIFICATION = _rx(
    r"\btu\s+choi\b",
    r"\bne\s+tranh\b",
    r"\bvien\s+co\b",
    r"\bvong\s+vo\b",
    r"\blang\s+tranh\b",
    r"\bkhong\s+tin\s+thi\s+thoi\b",
    r"\bkhoi\s+mua\b",
    r"\bdi\s+cho\s+khac\b",
    r"\bphi\s+thoi\s+gian\b",
    r"\bdung\s+hoi\s+nhieu\b",
    r"\bhoi\s+lam\s+gi\s+nhieu\b",
    r"\bnoi\s+nong\b",
    r"\bgat\s+gong\b",
    r"\bdoa\s+chan\b",
    r"\bchan\s+tin\s+nhan\b",
    r"\bblock\b",
    r"\bcamera\s+hong\b",
    r"\bcam\s+hong\b",
    r"\bkhong\s+(?:the\s+)?(?:quay|goi\s+video|chup|gui|cho\s+xem|cho\s+test|cho\s+check|cho\s+kiem|cung\s+cap|can\s+chung\s+minh)\b",
    r"\bkhong\s+ranh\s+(?:quay|chup|goi|tiep)\b",
    r"\b(?:refuse|evade|hostile|declined\s+to\s+verify)\b",
)
_NOT_EVADING_VERIF = _rx(
    r"\bkhong\s+(?:tu\s+choi|ne\s+tranh)\b",
    r"\bdong\s+y\b",
    r"\bsan\s+sang\b",
    r"\bhop\s+tac\b",
    r"\bquay\s+(?:video\s+)?lien\b",
    r"\bgui\s+ngay\b",
    r"\bcho\s+(?:xem|test|kiem)\s+thoai\s+mai\b",
    r"\bcooperat",
)
_UNNEGATED_EVADE = re.compile(
    r"(?<!khong )\b(?:tu\s+choi|khong\s+quay|khong\s+goi|khong\s+cho\s+xem|khong\s+tin\s+thi\s+thoi|"
    r"khoi\s+mua|noi\s+nong|gat\s+gong|block|vien\s+co|ne\s+tranh)\b",
    re.IGNORECASE,
)

HIGH_DEPOSIT_RATIO = 0.3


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


def _hits(facts: list[Optional[Fact]], patterns) -> list[Fact]:
    return [f for f in facts if f is not None and match_phrases(f"{f.value} {f.quote}", patterns)]


def _requests_secret(fact: Fact, evidence: dict[str, str]) -> bool:
    # A shortened quote may omit the negation immediately before the request.
    source = fold_vi(evidence.get(fact.source) or fact.quote)[0].lower()
    for clause in _CLAUSE.split(fold_vi(fact.quote)[0].lower()):
        if not any(rx.search(clause) for rx in _OTP):
            continue
        for match in re.finditer(r"\s+".join(map(re.escape, clause.split())), source):
            prefix = _CLAUSE.split(source[max(0, match.start() - 100):match.start()])[-1]
            context = " ".join((prefix + clause).split())
            # Remove notification verbs but keep a separate request to send the code back.
            request = _OTP_NOTICE.sub("\n", context)
            if not any(rx.search(request) for rx in _OTP):
                continue
            if not _OTP_WARNING.search(context) or re.search(r"\bkhong\b.*\bthi\b.*\b(?:khoa|phat|huy)\b", context):
                return True
    return False


def _cite(*facts: Fact) -> list[dict]:
    return [{"value": f.value, "source": f.source, "quote": f.quote} for f in facts]


def _txn(id: str, severity: Severity, title: str, description: str, facts: list[Fact], *,
         confidence: float, recommendation: str, **evidence) -> Finding:
    return Finding(id=id, analyzer="transaction", severity=severity,
                   title=title, description=description, evidence={"facts": _cite(*facts), **evidence},
                   confidence=confidence, recommendation=recommendation)


def _names_match(holder: str, seller: str) -> bool:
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
    s = fold_vi(text or "")[0].lower()
    if m := _COUNT_MULT.search(s):
        num = float(m.group(1).replace(",", "."))
        mult = 1_000_000 if m.group(2) in ("m", "tr", "trieu") else 1_000
        return round(num * mult)
    if m := _COUNT_PLAIN.search(s):
        return int(re.sub(r"[.,]", "", m.group(1)))
    return None


def _parse_channel_age_days(text: str, *, today: Optional[date] = None) -> Optional[int]:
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


_IN_PERSON_SHOP = _rx(
    r"\b(?:qua|den|ghe|ra|toi)\s+(?:shop|cua\s+hang|tiem)\b",
    r"\b(?:xem|check|test|kiem\s+tra)\s+(?:may|hang)\s+(?:thoai\s+mai|truc\s+tiep|tai\s+cho)\b",
)
_HOLD_REASON = _rx(
    r"\b(?:giu\s+(?:may|hang|do|slot)|hen\s+(?:ngay|cuoi\s+tuan|qua\s+lay)|cuoi\s+tuan\s+(?:qua|len|ghe)|de\s+danh|cho\s+(?:qua|den)\s+lay)\b"
)
_BIZ_ACCOUNT = re.compile(
    r"\b(?:cong\s+ty|cty|tnhh|co\s+phan|cp|khach\s+san|hotel|resort|homestay|villa|hostel|du\s+lich|travel|hospitality|group|doanh\s+nghiep|ho\s+kinh\s+doanh|hkd|lodge|retreat)\b",
    re.IGNORECASE,
)
_LODGING_STOP = {
    "phong", "dat", "book", "booking", "khach", "san", "hotel", "resort", "homestay", "villa", "hostel",
    "dem", "view", "bien", "nui", "gia", "re", "combo", "voucher", "deluxe", "vip", "standard", "suite",
    "doi", "don", "family", "cuoi", "tuan", "da", "lat", "nang", "phu", "quoc", "nha", "trang", "vung",
    "tau", "ha", "noi", "hcm", "tp", "sapa", "hoi", "an",
}
_LODGING_EXPLICIT = re.compile(r"\b(?:khach\s+san|hotel|resort|villa)\b", re.IGNORECASE)
_LODGING_REFUSE_OFFICIAL = _rx(
    r"\bkhong\s+(?:nhan|cho)\s+thanh\s+toan\s+(?:tai\s+quay|khi\s+nhan\s+phong|qua\s+(?:booking|agoda|traveloka|app|san))\b",
    r"\bkhong\s+qua\s+(?:booking|agoda|traveloka|app|san)\b",
    r"\bchi\s+(?:nhan\s+)?(?:ck|chuyen\s+khoan)\s+truc\s+tiep\b",
)
_URL_IN_TEXT = re.compile(r"(?:https?://|www\.)\S+", re.IGNORECASE)

_SE_RULES: dict[str, tuple[Severity, float, str, str, str]] = {
    "artificial_scarcity": (
        Severity.LOW,
        0.6,
        "Thao túng tâm lý: tạo khan hiếm giả",
        "Người bán tạo cảm giác sắp hết hàng/nhiều người hỏi để thúc ép bạn quyết định vội vàng.",
        "Giữ bình tĩnh kiểm chứng đầy đủ; không chuyển cọc chỉ vì sợ mất suất.",
    ),
    "time_pressure": (
        Severity.MEDIUM,
        0.65,
        "Thao túng tâm lý: ép quyết định gấp",
        "Người bán đặt giới hạn thời gian ngắn ép chuyển tiền ngay.",
        "Từ chối chuyển khoản khi đang bị hối thúc; dành thời gian kiểm tra kỹ thông tin.",
    ),
    "channel_isolation": (
        Severity.MEDIUM,
        0.7,
        "Thao túng tâm lý: kéo ra khỏi kênh có bảo vệ",
        "Người bán tìm cách chuyển giao dịch sang kênh riêng tư không có bảo vệ người mua.",
        "Giữ liên hệ và thanh toán qua nền tảng có bảo vệ hoặc giao dịch trực tiếp.",
    ),
    "authority_spoof": (
        Severity.MEDIUM,
        0.7,
        "Thao túng tâm lý: mượn danh uy tín / tổ chức",
        "Người bán viện dẫn danh nghĩa công ty/chính chủ/bên trung gian để tạo lòng tin nhận cọc.",
        "Tự tra cứu và gọi trực tiếp hotline chính thức của đơn vị được nhắc tới để đối chiếu.",
    ),
    "unverified_upfront": (
        Severity.MEDIUM,
        0.75,
        "Thao túng tâm lý: đòi trả trước không cho kiểm chứng",
        "Người bán yêu cầu chuyển tiền trước khi cho xem bằng chứng/mặt hàng/mã xác nhận hợp lệ.",
        "Không chuyển tiền trước khi kiểm tra trực tiếp hoặc nhận mã xác thực qua kênh chính thức.",
    ),
    "cross_evidence_contradiction": (
        Severity.MEDIUM,
        0.7,
        "Mâu thuẫn thông tin giữa các bằng chứng",
        "Các chi tiết về giá, địa điểm hoặc danh tính giữa bài đăng và tin nhắn không khớp nhau.",
        "Hỏi rõ điểm mâu thuẫn trước khi giao dịch; dừng ngay nếu người bán trả lời vòng vo.",
    ),
}


def _chk_field(c, name: str):
    return c.get(name) if isinstance(c, dict) else getattr(c, name, None)


def _verified_shop_address(checks: Optional[list]) -> bool:
    if not checks:
        return False
    if any(_chk_field(c, "check") == "place_reviews" and _chk_field(c, "status") == "hit" for c in checks):
        return False
    return any(
        (_chk_field(c, "check") == "geocode" and _chk_field(c, "status") == "ok")
        or (_chk_field(c, "check") == "place_reviews" and _chk_field(c, "status") in ("ok", "no_match"))
        for c in checks
    )


def _detect_lodging(
    facts: TransactionFacts,
    vietqrs: Optional[list[dict]],
    checks: Optional[list],
    prepay: list[Fact],
    pressure: list[Fact],
    off: list[Fact],
    seller_said: list[Fact],
) -> list[Finding]:
    out: list[Finding] = []
    holder_fact = facts.account_holder or next(
        (
            Fact(
                value=q["receiver_name"],
                source=q.get("_source") or "vietqr",
                quote=q.get("_quote") or q["receiver_name"],
            )
            for q in (vietqrs or [])
            if q.get("receiver_name")
        ),
        None,
    )
    if holder_fact and not _BIZ_ACCOUNT.search(fold_vi(holder_fact.value)[0].lower()):
        prop_text = fold_vi(
            " ".join(
                x for x in (
                    facts.product.value if facts.product else "",
                    facts.seller_name.value if facts.seller_name else "",
                )
                if x
            )
        )[0].lower()
        prop_tokens = {
            t for t in re.findall(r"[a-z]+", prop_text)
            if len(t) >= 2 and t not in _LODGING_STOP
        }
        holder_tokens = set(re.findall(r"[a-z]+", fold_vi(holder_fact.value)[0].lower()))
        if (
            _LODGING_EXPLICIT.search(prop_text)
            or (prop_tokens and not (prop_tokens & holder_tokens))
            or (facts.seller_name and not _names_match(holder_fact.value, facts.seller_name.value))
        ):
            out.append(_txn(
                "TXN_LODGING_PERSONAL_ACCOUNT",
                Severity.HIGH,
                "Đặt phòng nhưng chuyển cọc vào tài khoản cá nhân",
                "Giao dịch đặt khách sạn/cơ sở lưu trú nhưng yêu cầu chuyển tiền vào STK đứng tên cá nhân khác tên cơ sở — đây là dấu hiệu rất phổ biến của bẫy fanpage/link đặt phòng giả.",
                [f for f in (holder_fact, facts.product, facts.seller_name) if f],
                confidence=0.8,
                recommendation="Gọi trực tiếp hotline chính thức trên Google Maps/website của cơ sở lưu trú để xác nhận đúng tài khoản nhận cọc trước khi chuyển.",
            ))

    has_urgency = bool(pressure) or any(
        c.technique in ("time_pressure", "artificial_scarcity") for c in facts.manipulation_cues
    )
    refuse_official = _hits(seller_said + [facts.payment_method, facts.deposit_reason], _LODGING_REFUSE_OFFICIAL)
    has_unverified_link = (
        any(_URL_IN_TEXT.search(f.quote) for f in facts.seller_requests)
        or any(
            _chk_field(c, "kind") in ("domain", "link") and _chk_field(c, "status") == "hit"
            for c in (checks or [])
        )
    )
    has_bad_channel = (
        bool(off)
        or bool(refuse_official)
        or has_unverified_link
        or any(c.technique == "channel_isolation" for c in facts.manipulation_cues)
        or any(f.id == "TXN_LODGING_PERSONAL_ACCOUNT" for f in out)
    )
    if prepay and has_urgency and has_bad_channel:
        se_cite = [
            Fact(value=c.technique, source=c.source, quote=c.quote)
            for c in facts.manipulation_cues
            if c.technique in ("time_pressure", "artificial_scarcity", "channel_isolation")
        ]
        cite = [f for f in [*prepay, *pressure, *off, *refuse_official, *se_cite] if f is not None]
        out.append(_txn(
            "TXN_LODGING_URGENT_DEPOSIT",
            Severity.HIGH,
            "Thúc chuyển cọc đặt phòng gấp qua kênh chưa xác thực",
            "Người bán hối thúc chuyển cọc giữ phòng gấp kèm kênh thanh toán cá nhân, link lạ hoặc từ chối thanh toán tại quầy / nền tảng chính thức.",
            cite,
            confidence=0.8,
            recommendation="Không chuyển cọc gấp. Hãy kiểm tra phòng qua ứng dụng đặt phòng chính thức hoặc gọi thẳng lễ tân từ số niêm yết trên Google Maps.",
        ))
    return out


_SCAM_RULES: dict[str, tuple[str, Severity, str, str, str]] = {
    "fake_rental": (
        "SCAM_FAKE_RENTAL", Severity.MEDIUM,
        "Đòi cọc thuê nhà nhưng không cho xem nhà",
        "Người cho thuê đòi cọc cho một căn mà người thuê không được tới xem, thường hứa gửi chìa khoá sau khi nhận tiền.",
        "Chỉ cọc sau khi bạn hoặc người quen đã tới xem nhà, và ghi khoản cọc vào giấy tờ có tên, số điện thoại của chủ nhà.",
    ),
    "parcel_fee": (
        "SCAM_PARCEL_SMISHING", Severity.HIGH,
        "Kịch bản giả shipper (đòi phí giao hàng, giữ bưu kiện)",
        "Tin nhắn mạo danh đơn vị giao hàng, đòi một khoản phí để nhận hoặc giao lại bưu kiện.",
        "Đừng trả tiền hay mở link. Chỉ tra cứu đơn hàng trên app hoặc trang chính thức của đơn vị giao hàng, tự gõ địa chỉ.",
    ),
    "bank_otp": (
        "SCAM_BANK_OTP", Severity.HIGH,
        "Kịch bản lừa qua ngân hàng, OTP, chuyển khoản",
        "Bên kia xin mã OTP, mật khẩu, thông tin thẻ hoặc bắt 'xác minh tài khoản' qua link.",
        "Không bao giờ đưa mã OTP hay xác nhận thông tin qua link. Liên hệ ngân hàng qua app chính thức hoặc số in trên thẻ.",
    ),
    "fake_job": (
        "SCAM_FAKE_JOB", Severity.HIGH,
        "Tuyển dụng giả (việc nhẹ lương cao, cho mượn tài khoản)",
        "Lời mời việc dễ mà thu nhập cao, làm nhiệm vụ ăn hoa hồng, hoặc nhờ cho tiền đi qua tài khoản của bạn.",
        "Đừng nhận việc cho tiền đi qua tài khoản của bạn. Tự xác minh nhà tuyển dụng qua kênh khác.",
    ),
    "investment": (
        "SCAM_INVESTMENT_CRYPTO", Severity.HIGH,
        "Mồi nhử đầu tư, tiền ảo 'cam kết lợi nhuận'",
        "Lời mời đầu tư hứa lợi nhuận chắc chắn, thường qua sàn tiền ảo hoặc sàn giao dịch lạ.",
        "Bỏ qua lời mời đầu tư không mong đợi; kiểm tra 'sàn' hay 'công ty môi giới' trong danh sách được cấp phép của Ủy ban Chứng khoán Nhà nước trước khi tham gia.",
    ),
    "loan_upfront": (
        "SCAM_LOAN_UPFRONT", Severity.HIGH,
        "Bao duyệt trả góp nhưng đòi tiền trước",
        "Bên kia đòi một khoản phí trước khi khoản vay hay hồ sơ trả góp được duyệt.",
        "Không đưa tiền trước để 'bao duyệt'. Chỉ trả khi đã cầm máy và hợp đồng trả góp có tên công ty tài chính thật.",
    ),
    "prize_lottery": (
        "SCAM_PRIZE_LOTTERY", Severity.HIGH,
        "Mồi nhử trúng thưởng, xổ số, thẻ quà tặng",
        "Báo bạn trúng một giải chưa từng tham gia, rồi đòi phí hoặc thông tin để nhận.",
        "Không thể trúng giải mà mình chưa từng tham gia. Đừng bấm link hay cung cấp thông tin cá nhân, thông tin thanh toán.",
    ),
    "romance": (
        "SCAM_ROMANCE", Severity.MEDIUM,
        "Kịch bản lừa tình (tán tỉnh rồi hỏi tiền)",
        "Người quen qua mạng, chưa gặp mặt, bắt đầu hỏi vay hoặc nhờ chuyển tiền.",
        "Không bao giờ gửi tiền cho người chưa gặp mặt. Tìm ảnh của họ bằng Google Hình ảnh để xem có bị lấy ảnh người khác không.",
    ),
    "family_distress": (
        "SCAM_FAMILY_IN_DISTRESS", Severity.HIGH,
        "Giả người thân đổi số, cần tiền gấp",
        "Người tự nhận là người thân, nhắn từ số mới và cần tiền gấp.",
        "Gọi cho người thân bằng số bạn đã biết trước khi gửi tiền. Hỏi một câu chỉ người đó mới trả lời được.",
    ),
    "tech_support": (
        "SCAM_TECH_SUPPORT", Severity.HIGH,
        "Giả hỗ trợ kỹ thuật, dọa 'thiết bị bị nhiễm virus'",
        "Báo thiết bị bị nhiễm virus hoặc lỗi, bắt gọi số lạ hay cài phần mềm điều khiển từ xa.",
        "Hãng thật không tự liên hệ báo máy bạn nhiễm virus. Đừng gọi số đó hay cho người lạ điều khiển máy từ xa.",
    ),
    "threat": (
        "CONTENT_THREAT", Severity.MEDIUM,
        "Đe dọa hậu quả để ép làm theo",
        "Dọa khoá tài khoản, báo công an hoặc kiện nếu không làm theo.",
        "Đừng làm theo lời đe dọa trong tin nhắn; tự kiểm tra tài khoản qua kênh chính thức.",
    ),
    "community_warning": (
        "SCAM_COMMUNITY_WARNING", Severity.MEDIUM,
        "Có người cảnh báo về bên này",
        "Bằng chứng có lời người khác cảnh báo rằng người bán hay tài khoản này lừa đảo. Đây là phản ánh chưa được xác minh.",
        "Tìm tên, số điện thoại, tài khoản của bên này kèm từ 'lừa đảo' và đọc các phản ánh khác.",
    ),
}

KEYWORD_GUESSES = frozenset(rule[0] for rule in _SCAM_RULES.values()) | {
    "CONTENT_AUTHORITY_IMPERSONATION", "CONTENT_CREDENTIAL_REQUEST", "CONTENT_FINANCIAL_LURE",
    "CONTENT_GENERIC_GREETING", "CONTENT_URGENCY",
}


SCAM_THRESHOLD = 0.7


def _detect_scam_signals(facts: TransactionFacts) -> list[Finding]:
    findings: list[Finding] = []
    for sig in facts.scam_signals:
        if sig.probability < SCAM_THRESHOLD or sig.family not in _SCAM_RULES:
            continue
        fid, sev, title, desc, rec = _SCAM_RULES[sig.family]
        findings.append(_txn(
            fid, sev, title, f"{desc} AI đọc cả cuộc trò chuyện và đánh giá khả năng khoảng {sig.probability:.0%}.",
            [], confidence=sig.probability, recommendation=rec, probability=sig.probability, model=facts.scam_model,
        ))
    return findings


def _detect_manipulation_cues(facts: TransactionFacts) -> list[Finding]:
    grouped: dict[str, list[Fact]] = {}
    for cue in facts.manipulation_cues:
        if cue.technique not in _SE_RULES:
            continue
        grouped.setdefault(cue.technique, []).append(
            Fact(value=cue.technique, source=cue.source, quote=cue.quote)
        )
    findings: list[Finding] = []
    for tech, cite in grouped.items():
        sev, conf, title, desc, rec = _SE_RULES[tech]
        findings.append(_txn(
            f"TXN_SE_{tech.upper()}",
            sev,
            title,
            desc,
            cite,
            confidence=conf,
            recommendation=rec,
            technique=tech,
        ))
    return findings


_BRAND_GROUPS: dict[str, re.Pattern[str]] = {
    "apple_phone": re.compile(r"\biphone\b"),
    "apple_laptop": re.compile(r"\bmacbook\b"),
    "lenovo": re.compile(r"\bthinkpad\b"),
    "dell": re.compile(r"\b(?:dell|xps|latitude)\b"),
    "hp": re.compile(r"\b(?:elitebook|probook|pavilion)\b"),
    "asus": re.compile(r"\b(?:asus|zenbook|rog|vivobook)\b"),
    "samsung": re.compile(r"\b(?:samsung|galaxy)\b"),
    "canon": re.compile(r"\bcanon\b"),
    "sony": re.compile(r"\bsony\b"),
    "fujifilm": re.compile(r"\bfujifilm\b"),
}
_MINT_CLAIM = re.compile(
    r"(?:\b(?:moi|dep)\s*9[89](?:/99)?\s*%|\b(?:like\s*new|nhu\s*moi|"
    r"khong\s*tray|khong\s*xuoc|khong\s*mop|dep\s*keng|"
    r"khong\s*t[iy]\s*vet|nguyen\s*seal|man\s*dep\s*khong\s*am)\b)"
)
_DEFECT_DAMAGE = re.compile(
    r"\b(?:tray|xuoc|mop|nut|vo|be|troc\s+son|soc\s+man|am\s+man|"
    r"diem\s+chet|chay\s+muc|me|cong|scratch(?:ed|es)?|crack(?:ed|s)?|dent(?:ed|s)?|damaged|broken)\b"
)


def _detect_visual_mismatch(
    facts: TransactionFacts,
    product_visions: Optional[list[dict]],
) -> list[Finding]:
    if not product_visions:
        return []
    ok_visions = [v for v in product_visions if isinstance(v, dict) and v.get("status") == "ok"]
    if not ok_visions:
        return []

    out: list[Finding] = []
    mint_facts = [
        f
        for f in ([facts.product] if facts.product else []) + list(facts.seller_claims)
        if f is not None and _MINT_CLAIM.search(fold_vi(f"{f.value} {f.quote}")[0].lower())
    ]
    if mint_facts:
        for v in ok_visions:
            defects = [str(d) for d in (v.get("visible_defects") or []) if d]
            bad_defects = [
                d for d in defects if _DEFECT_DAMAGE.search(fold_vi(d)[0].lower())
            ]
            if bad_defects:
                src = v.get("_source") or "product_photo"
                photo_fact = Fact(
                    value=", ".join(bad_defects),
                    source=src,
                    quote=str(v.get("condition_summary") or ", ".join(bad_defects)),
                )
                out.append(_txn(
                    "IMAGE_VISUAL_MISMATCH",
                    Severity.MEDIUM,
                    "Mô tả ngoại trang không khớp với ảnh sản phẩm",
                    f"Người bán cam kết tình trạng '{mint_facts[0].quote}' nhưng ảnh chụp cho thấy dấu hiệu hư hại: {', '.join(bad_defects)}.",
                    [mint_facts[0], photo_fact],
                    confidence=0.65,
                    recommendation="Yêu cầu người bán giải thích vết hư hại trên ảnh và quay video cận cảnh trước khi giao dịch.",
                    visible_defects=bad_defects,
                ))
                break

    if facts.product:
        prod_text = fold_vi(f"{facts.product.value} {facts.product.quote}")[0].lower()
        claim_groups = {g for g, rx in _BRAND_GROUPS.items() if rx.search(prod_text)}
        if claim_groups:
            for v in ok_visions:
                detected = str(v.get("item_detected") or "").strip()
                if not detected:
                    continue
                det_text = fold_vi(detected)[0].lower()
                det_groups = {g for g, rx in _BRAND_GROUPS.items() if rx.search(det_text)}
                if det_groups and not (claim_groups & det_groups):
                    src = v.get("_source") or "product_photo"
                    photo_fact = Fact(value=detected, source=src, quote=detected)
                    out.append(_txn(
                        "IMAGE_VISUAL_MISMATCH",
                        Severity.MEDIUM,
                        "Sản phẩm trong ảnh khác hãng/dòng máy người bán rao",
                        f"Tin rao ghi '{facts.product.value}' nhưng ảnh chụp được nhận diện là '{detected}'.",
                        [facts.product, photo_fact],
                        confidence=0.65,
                        recommendation="Kiểm tra lại ảnh đúng sản phẩm và yêu cầu ảnh chụp kèm thông số/serial máy thực tế.",
                        item_detected=detected,
                    ))
                    break

    return out


def detect_transaction(
    facts: TransactionFacts,
    vietqrs: Optional[list[dict]] = None,
    checks: Optional[list] = None,
    product_visions: Optional[list[dict]] = None,
    evidence: Optional[dict[str, str]] = None,
) -> list[Finding]:
    out: list[Finding] = []
    seller_said = facts.seller_requests + facts.seller_claims

    otp = [f for f in facts.seller_requests if _requests_secret(f, evidence or {})]
    if otp:
        out.append(_txn("TXN_OTP_REQUEST", Severity.CRITICAL, "Bên kia xin mã OTP / mật khẩu",
                        "Bên kia yêu cầu tiết lộ thông tin có thể dùng để chiếm tài khoản.", otp, confidence=0.9,
                        recommendation="Không gửi OTP hay mật khẩu cho người khác."))

    spoken = seller_said + [facts.payment_method, facts.deposit_reason] + [
        Fact(value=c.technique, source=c.source, quote=c.quote) for c in facts.manipulation_cues]
    pay_to_get = _hits(spoken, _PAY_TO_RECEIVE)
    if pay_to_get:
        out.append(_txn("TXN_PAY_TO_RECEIVE", Severity.CRITICAL, "Phải chuyển tiền trước mới được nhận tiền",
                        "Bên kia bắt chuyển hoặc nạp tiền để được nhận hoa hồng, lợi nhuận, rút tiền hay hoàn tiền. "
                        "Đây là lõi của lừa làm nhiệm vụ, đầu tư giả và lừa hoàn tiền.", pay_to_get, confidence=0.9,
                        recommendation="Không chuyển thêm đồng nào. Tiền thật không bao giờ cần nạp trước để được rút ra."))

    shipper = _hits(seller_said, _SHIPPER)
    unseen = _hits(seller_said, _NOT_IN_HAND)
    transfer = _hits([facts.payment_method] + facts.seller_requests, _TRANSFER)
    if shipper and unseen and transfer:
        out.append(_txn("TXN_SHIPPER_TRANSFER_UNSEEN", Severity.HIGH,
                        "Người tự xưng shipper đòi chuyển khoản cho hàng bạn chưa cầm trên tay",
                        "Hàng được nói là đã để ở chỗ khác (chỗ cũ, bảo vệ, lễ tân…) và bạn bị yêu cầu chuyển khoản ngay. "
                        "Đây là kịch bản giả shipper phổ biến.", shipper + unseen + transfer, confidence=0.8,
                        recommendation="Chỉ trả tiền khi đã cầm đúng kiện hàng của bạn, và kiểm tra đơn trên app của shop hoặc đơn vị giao hàng."))

    prepay =([facts.deposit] if facts.deposit else []) + _hits(facts.seller_requests + [facts.payment_method], _PREPAY)
    safe = _hits([facts.payment_method, facts.deposit_reason] + facts.seller_requests, _SAFE_PAYMENT)
    avoid = _hits(seller_said + [facts.payment_method, facts.deposit_reason], _AVOID_MEETING)
    if prepay and facts.deal_type != "lodging":
        in_person = safe or _hits(
            [facts.payment_method, facts.deposit_reason, facts.deposit] + seller_said,
            _IN_PERSON_SHOP,
        )
        hold_reason = _hits(
            [facts.deposit_reason, facts.deposit] + facts.seller_requests + facts.seller_claims,
            _HOLD_REASON,
        )
        small_hold_deposit = bool(
            facts.deposit_vnd
            and facts.asking_price_vnd
            and 0 < facts.deposit_vnd <= 1_000_000
            and (facts.deposit_vnd / facts.asking_price_vnd) <= 0.15
        )
        if _verified_shop_address(checks) and in_person and not avoid and small_hold_deposit and hold_reason:
            out.append(_txn(
                "TXN_DEPOSIT_BEFORE_INSPECTION",
                Severity.LOW,
                "Đặt cọc nhỏ giữ hàng tại shop có địa chỉ rõ ràng",
                f"Mức cọc nhỏ ({format_vnd(facts.deposit_vnd)}, <= 15% giá bán) để giữ hàng hẹn qua xem trực tiếp tại shop có địa chỉ trên bản đồ. Vẫn kiểm tra đúng chủ shop và máy thực tế trước khi thanh toán.",
                [f for f in (prepay + in_person + hold_reason) if f],
                confidence=0.45,
                recommendation="Kiểm tra đúng chủ tài khoản của shop trước khi chuyển cọc nhỏ và test kỹ máy tại cửa hàng.",
            ))
        else:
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

    if facts.seller_verification_response is not None:
        resp_text = f"{facts.seller_verification_response.value} {facts.seller_verification_response.quote}"
        resp_folded = fold_vi(resp_text)[0].lower()
        if _hits([facts.seller_verification_response], _EVADES_VERIFICATION):
            is_coop = bool(_hits([facts.seller_verification_response], _NOT_EVADING_VERIF))
            if not (is_coop and not _UNNEGATED_EVADE.search(resp_folded)):
                out.append(_txn(
                    "TXN_EVADES_VERIFICATION",
                    Severity.HIGH,
                    "Người bán né tránh / từ chối yêu cầu kiểm chứng",
                    "Người bán viện cớ, nổi nóng hoặc từ chối quay video, gọi kiểm tra hay cung cấp bằng chứng xác thực khi được hỏi.",
                    [facts.seller_verification_response],
                    confidence=0.8,
                    recommendation="Không chuyển tiền hay đặt cọc khi người bán né tránh kiểm chứng. Yêu cầu video call trực tiếp hoặc giao dịch COD đồng kiểm / gặp mặt.",
                ))

    if facts.deal_type == "lodging":
        out.extend(_detect_lodging(facts, vietqrs, checks, prepay, pressure, off, seller_said))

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
    out.extend(_detect_manipulation_cues(facts))
    out.extend(_detect_scam_signals(facts))
    out.extend(_detect_visual_mismatch(facts, product_visions))
    return out


def _label(node: dict) -> str:
    review = node.get("review") or {}
    parts = [CATEGORY_VI.get(review.get("category", ""), "")] if review else []
    if review.get("complaints"):
        parts.append(f"{review['complaints']} bình luận tố cáo")
    reverse = node.get("reverse") or {}
    if reverse.get("status") == "hit":
        parts.append("ảnh đã có trên mạng")
    parts += node.get("signs", [])[:2]
    return "; ".join(p for p in parts if p) or node.get("detail") or ""


def exploration_checks(nodes: list[dict]) -> list:
    return [Check(target=n["value"], kind="link" if n["kind"] == "url" else "image", check="deep_probe",
                  status=n.get("status", "not_checked"), detail=_label(n) or None, url=n["value"],
                  evidence_ids=[n["root"]] if n.get("root") else [])
            for n in nodes]


def exploration_finding(nodes: list[dict]) -> Optional[Finding]:
    hits = [n for n in nodes if n.get("status") == "hit"]
    if not hits:
        return None
    severe = any((n.get("review") or {}).get("category") in RISKY_CATEGORIES
                 or (n.get("review") or {}).get("risk") == "high" for n in hits)
    return Finding(
        id="LINKED_CONTENT_RISK", analyzer="explore",
        severity=Severity.HIGH if severe else Severity.MEDIUM,
        title=f"{len(hits)} trang hoặc ảnh liên kết có dấu hiệu rủi ro",
        description="Hệ thống đã lần theo các link và ảnh người bán đưa (và link, ảnh bên trong chúng). "
                    "Các mục sau có dấu hiệu đáng ngờ: "
                    + " | ".join(f"{n['value'][:80]}: {_label(n)}" for n in hits[:5]),
        evidence={"items": [{"value": n["value"], "depth": n["depth"], "label": _label(n)} for n in hits]},
        confidence=0.7,
        recommendation="Xem bước 'Điều tra sâu' trong workflow để biết từng trang và ảnh đã kiểm tra trước khi chuyển tiền.",
    )
