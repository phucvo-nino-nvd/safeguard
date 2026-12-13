from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field


@dataclass
class ChatResult:
    content: str = ""
    tool_calls: list[dict[str, Any]] = field(default_factory=list)
    error: Optional[str] = None


class Model(BaseModel):

    model_config = ConfigDict(use_enum_values=True, extra="forbid", validate_default=True)


class SourceType(str, Enum):

    EMAIL = "email"
    CHAT = "chat"
    WEB = "web"
    SOCIAL = "social"
    URL = "url"
    AUDIO = "audio"


class UrlItem(Model):

    href: str
    display_text: Optional[str] = None
    source: str = Field("html", description="'html', 'text', or 'header'")
    scheme: Optional[str] = None
    host: Optional[str] = None


class Attachment(Model):

    model_config = ConfigDict(extra="ignore")

    filename: Optional[str] = None
    sha256: Optional[str] = None


class ChatTurn(Model):

    side: Literal["left", "right", "center"]
    text: str


class OcrBox(Model):
    text: str
    x: float
    y: float
    w: float
    h: float


class EmailArtifact(Model):

    model_config = ConfigDict(extra="ignore")

    artifact_id: str = Field(..., description="Stable id (sha256 of the raw message, truncated)")
    source_format: str = Field("eml", description="'eml', 'msg', 'image', 'url', 'text', 'audio'")
    source_type: SourceType = Field(SourceType.EMAIL, description="channel: email/chat/web/social/url/audio")

    from_addr: Optional[str] = None
    reply_to: list[str] = Field(default_factory=list)
    return_path: Optional[str] = None
    subject: Optional[str] = None
    received_ips: list[str] = Field(default_factory=list, description="Sender IPs from the Received headers")

    body_text: Optional[str] = None
    urls: list[UrlItem] = Field(default_factory=list)
    attachments: list[Attachment] = Field(default_factory=list)

    phones: list[str] = Field(default_factory=list, description="Phone numbers / short-codes extracted")
    emails: list[str] = Field(default_factory=list, description="Email addresses written in the text")
    addresses: list[str] = Field(default_factory=list, description="Street addresses / 📍 locations, not the buyer's lines")
    handles: list[str] = Field(default_factory=list, description="@handles / usernames extracted")
    image_sha256: Optional[str] = Field(None, description="SHA-256 of the source screenshot, if any")
    product_photo: bool = False
    image_web: Optional[dict] = None
    product_vision: Optional[dict] = None
    ocr_engine: Optional[str] = Field(None, description="OCR engine used, e.g. 'datalab'")
    ocr_confidence: Optional[float] = Field(None, description="Median OCR confidence 0..1")
    sender_hint: Optional[str] = Field(None, description="Sender inferred from a chat header (@handle/phone)")
    turns: list[ChatTurn] = Field(default_factory=list, description="Chat bubbles by side (screenshots only)")
    ocr_boxes: list[OcrBox] = Field(default_factory=list, description="OCR text blocks, coordinates as fractions of the image")
    vietqr: list[dict] = Field(default_factory=list, description="Decoded VietQR / MoMo payment QR payloads")


@dataclass
class OcrToken:

    text: str
    bbox: tuple[int, int, int, int]
    conf: Optional[float] = None


@dataclass
class OcrResult:

    tokens: list[OcrToken] = field(default_factory=list)
    text: str = ""
    mean_confidence: Optional[float] = None
    engine: Optional[str] = None
    theme: str = "unknown"
    warnings: list[str] = field(default_factory=list)


class Severity(str, Enum):

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}[self.value]


class Finding(Model):

    id: str = Field(..., description="Stable code, e.g. 'TXN_OTP_REQUEST'")
    analyzer: str = Field(..., description="Module that produced it, e.g. 'scam_patterns'")
    severity: Severity
    title: str
    description: str
    evidence: dict[str, Any] = Field(default_factory=dict)
    confidence: float = Field(1.0, ge=0.0, le=1.0, description="How sure the analyzer is")
    recommendation: Optional[str] = None


class IOC(Model):

    type: str = Field(..., description="'url' | 'domain' | 'ip' | 'email' | 'phone' | 'sha256'")
    value: str
    defanged: Optional[str] = None
    reputation: Optional[str] = Field(None, description="'malicious'|'suspicious'|'clean'|'unknown'|'unresolvable'")
    source: Optional[str] = Field(None, description="which analyzer/feed surfaced it")
    detail: Optional[str] = None


class Fact(Model):

    value: str = Field(..., description="Dữ kiện viết trong vài chữ, giữ ngôn ngữ gốc")
    source: str = Field(..., description="id của khối bằng chứng chứa câu trích")
    quote: str = Field(..., description="Đoạn ngắn chép đúng từng ký tự từ bằng chứng đó")


class ChannelProfile(Model):

    channel_kind: Literal["fb_group", "fb_profile", "chotot_profile", "shop_page", "other"] = "other"
    name: Optional[Fact] = Field(None, description="Tên nhóm, shop hoặc trang cá nhân người bán")
    members_count: Optional[Fact] = Field(None, description="Số thành viên hoặc người theo dõi, vd '120 thành viên'")
    posts_per_day: Optional[Fact] = Field(None, description="Mức độ đăng bài, vd '0 bài viết hôm nay'")
    created_or_active_since: Optional[Fact] = Field(None, description="Ngày tạo hoặc ngày tham gia, vd 'Tạo 03/2026'")
    badges: list[Fact] = Field(default_factory=list, description="Huy hiệu tin cậy/trạng thái như 'Tài khoản mới' hay 'Đã khóa trang cá nhân'")


ManipulationTechnique = Literal[
    "artificial_scarcity",
    "time_pressure",
    "channel_isolation",
    "authority_spoof",
    "unverified_upfront",
    "cross_evidence_contradiction",
]


class ManipulationCue(Model):

    technique: ManipulationTechnique
    source: str = Field(..., description="id của khối bằng chứng chứa câu trích")
    quote: str = Field(..., description="Đoạn ngắn nguyên văn từ lời người bán/tin đăng (KHÔNG BAO GIỜ từ dòng [right] của người mua)")


ScamFamily = Literal[
    "fake_rental",
    "parcel_fee",
    "bank_otp",
    "fake_job",
    "investment",
    "loan_upfront",
    "prize_lottery",
    "romance",
    "family_distress",
    "tech_support",
    "threat",
    "community_warning",
]


class ScamSignal(Model):

    family: ScamFamily
    probability: float = Field(..., ge=0, le=1)


class ExtractedFacts(Model):

    deal_type: Literal["electronics", "lodging", "rental", "other"] = Field(
        "other",
        description="Loại giao dịch: electronics (laptop/điện thoại/máy ảnh/đồ công nghệ), lodging (đặt khách sạn/homestay/resort/villa), rental (thuê phòng/căn hộ) hoặc other",
    )
    product: Optional[Fact] = Field(None, description="Món hàng được bán: model, cấu hình, tình trạng")
    asking_price: Optional[Fact] = Field(None, description="Giá người bán đưa ra cho món hàng")
    deposit: Optional[Fact] = Field(None, description="Tiền cọc / tiền trả trước người bán đòi")
    deposit_reason: Optional[Fact] = Field(
        None,
        description="Lý do người bán đưa ra khi đòi cọc, vd 'cọc giữ máy cuối tuần qua lấy', 'cọc giữ phòng'",
    )
    payment_method: Optional[Fact] = Field(
        None, description="Cách thanh toán: chuyển khoản trước, COD, gặp trực tiếp, ví điện tử…")
    bank_account_number: Optional[Fact] = Field(None, description="Số tài khoản nhận tiền (STK)")
    bank_name: Optional[Fact] = Field(None, description="Ngân hàng của tài khoản đó")
    account_holder: Optional[Fact] = Field(None, description="Tên chủ tài khoản nhận tiền")
    seller_name: Optional[Fact] = Field(None, description="Tên người bán dùng")
    seller_contacts: list[Fact] = Field(default_factory=list, description="Số điện thoại, @tên tài khoản, link trang cá nhân")
    customer_phones: list[Fact] = Field(default_factory=list, description="Số điện thoại của khách hàng đang nhờ hỗ trợ, kèm câu xác định chủ số")
    seller_claims: list[Fact] = Field(
        default_factory=list, description="Điều bên kia khẳng định về danh tính, sự việc hoặc sản phẩm")
    seller_requests: list[Fact] = Field(
        default_factory=list,
        description="Điều bên kia yêu cầu người nhận làm, ví dụ cọc trước, chuyển khoản, gửi OTP, bấm link")
    seller_verification_response: Optional[Fact] = Field(
        None,
        description="Người bán phản ứng thế nào khi được đề nghị kiểm chứng (hợp tác hay né tránh/từ chối/nổi cáu)",
    )
    manipulation_cues: list[ManipulationCue] = Field(
        default_factory=list,
        description="Thủ đoạn thao túng của bên kia thuộc 6 loại cố định, trích nguyên văn và không lấy từ dòng [right]",
    )
    channel_profile: Optional[ChannelProfile] = Field(
        None,
        description="Thông tin kênh/nhóm/trang cá nhân người bán (tên, số thành viên/người theo dõi, số bài/ngày, ngày tạo/tham gia, huy hiệu)",
    )


class TransactionFacts(ExtractedFacts):

    asking_price_vnd: Optional[int] = Field(None, description="Parsed from the quote by code, never by the LLM")
    deposit_vnd: Optional[int] = Field(None, description="Parsed from the quote by code, never by the LLM")
    based_on: list[str] = Field(default_factory=list, description="Evidence ids read for this version")
    ungrounded: list[str] = Field(
        default_factory=list, description="Fields dropped because their source/quote was not found")
    model: Optional[str] = None
    scam_signals: list[ScamSignal] = Field(
        default_factory=list, description="Classifier probability per scam script, over all evidence in based_on")
    scam_model: Optional[str] = Field(None, description="Classifier that produced scam_signals; None = not judged")


class ExtractRequest(BaseModel):
    session_id: str = Field(..., description="The case: a session whose uploads are the evidence")


class FactsVersion(BaseModel):
    version: int = Field(..., description="1-based; each extraction of a session appends one")
    created: str
    facts: TransactionFacts
    findings: list[Finding] = Field(default_factory=list, description="detect_transaction(facts); recomputed, not stored")


class AnalysisResult(Model):
    local_only: bool = False

    findings: list[Finding] = Field(default_factory=list)
    iocs: list[IOC] = Field(default_factory=list, description="Residual indicators for the appendix")
    analyzer_status: dict[str, str] = Field(
        default_factory=dict, description="analyzer -> 'ok'|'skipped'|'degraded:<reason>'|'error:<x>'"
    )


class CaseVerdict(str, Enum):

    HIGH_RISK = "high_risk"
    SUSPICIOUS = "suspicious"
    VERIFICATION_REQUIRED = "verification_required"
    LOW_RISK = "low_risk"


class Location(Model):

    evidence_id: str
    file: Optional[str] = None
    quote: Optional[str] = Field(None, description="Words in that evidence; None = the evidence as a whole")
    note: Optional[str] = None


class Reason(Model):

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

    action: Literal["stop", "caution", "verify_and_cap"]
    title: str
    detail: str
    bank_name: Optional[str] = None
    account_number: Optional[str] = None
    account_holder: Optional[str] = None
    amount_vnd: Optional[int] = None
    qr_amount_vnd: Optional[int] = None
    purpose: Optional[str] = None


class AgentConclusion(Model):
    reasons: list[dict] = Field(default_factory=list, description="Grounded reasons: text, quote, evidence_id, source (case | lookup)")
    tools_called: list[str] = Field(default_factory=list)
    floors_applied: list[str] = Field(default_factory=list)


class CaseAssessment(Model):
    session_id: str
    verdict: Optional[CaseVerdict] = Field(None, description="The investigator agent's verdict; None = it has not concluded")
    summary: str = ""
    agent: Optional[AgentConclusion] = None
    facts_version: Optional[int] = Field(None, description="Latest /extract version used; None = never extracted")
    facts_stale: bool = Field(False, description="Evidence was added/removed after that extraction")
    reasons: list[Reason] = Field(default_factory=list, description="Non-info rule findings, deduped, worst first, with locations")
    evidence: list[EvidenceSummary] = Field(default_factory=list, description="Per-evidence tools and facts, upload order")
    missing: list[str] = Field(default_factory=list, description="Key facts not established by the evidence")
    not_checked: list[str] = Field(default_factory=list, description="Checks that did not run (NOT_CHECKED)")
    checks: list[Check] = Field(default_factory=list, description="Each phone/domain seen and what each lookup found")
    transfer_gate: Optional[TransferGate] = None
