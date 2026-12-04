from __future__ import annotations

import base64
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_serializer, field_validator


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


class AuthCheck(str, Enum):

    PASS = "pass"
    FAIL = "fail"
    SOFTFAIL = "softfail"
    NEUTRAL = "neutral"
    NONE = "none"
    TEMPERROR = "temperror"
    PERMERROR = "permerror"
    NOT_CHECKED = "not_checked"


class ReceivedHop(Model):

    index: int = Field(..., description="0 = topmost/newest hop")
    raw: str
    from_host: Optional[str] = None
    from_ip: Optional[str] = None
    by_host: Optional[str] = None
    with_protocol: Optional[str] = None
    hop_id: Optional[str] = None
    helo: Optional[str] = None
    timestamp: Optional[datetime] = None
    delay_seconds: Optional[float] = Field(
        None, description="Seconds elapsed vs. the next (older) hop; None if unknown"
    )


class AuthResults(Model):

    declared_spf: AuthCheck = AuthCheck.NOT_CHECKED
    declared_dkim: AuthCheck = AuthCheck.NOT_CHECKED
    declared_dmarc: AuthCheck = AuthCheck.NOT_CHECKED
    authentication_results_raw: list[str] = Field(default_factory=list)
    arc_raw: list[str] = Field(default_factory=list)
    received_spf_raw: list[str] = Field(default_factory=list)

    verified_spf: AuthCheck = AuthCheck.NOT_CHECKED
    verified_dkim: AuthCheck = AuthCheck.NOT_CHECKED
    verified_dmarc: AuthCheck = AuthCheck.NOT_CHECKED
    spf_domain: Optional[str] = None
    dkim_domains: list[str] = Field(default_factory=list)
    dmarc_policy: Optional[str] = None
    dmarc_aligned_spf: Optional[bool] = None
    dmarc_aligned_dkim: Optional[bool] = None
    notes: list[str] = Field(default_factory=list)


class UrlItem(Model):

    href: str
    display_text: Optional[str] = None
    source: str = Field("html", description="'html', 'text', or 'header'")
    scheme: Optional[str] = None
    host: Optional[str] = None


class Attachment(Model):

    filename: Optional[str] = None
    content_type: Optional[str] = Field(None, description="MIME type as *declared* in the part")
    size: int = 0
    sha256: Optional[str] = None
    content_disposition: Optional[str] = None
    data: Optional[bytes] = Field(
        default=None, repr=False, description="Raw bytes; base64 in JSON, excluded from reports"
    )

    @field_serializer("data")
    def _ser_data(self, value: Optional[bytes]) -> Optional[str]:
        return None if value is None else base64.b64encode(value).decode("ascii")

    @field_validator("data", mode="before")
    @classmethod
    def _deser_data(cls, value: Any) -> Optional[bytes]:
        if value is None or isinstance(value, (bytes, bytearray)):
            return bytes(value) if value is not None else None
        if isinstance(value, str):
            return base64.b64decode(value.encode("ascii"))
        raise TypeError(f"attachment data must be bytes|base64-str, got {type(value)!r}")


class InlineImage(Model):

    content_id: Optional[str] = None
    filename: Optional[str] = None
    content_type: Optional[str] = None
    size: int = 0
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

    artifact_id: str = Field(..., description="Stable id (sha256 of the raw message, truncated)")
    source_path: Optional[str] = None
    source_format: str = Field("eml", description="'eml', 'msg', 'image', 'url', 'html', 'audio'")
    source_type: SourceType = Field(SourceType.EMAIL, description="channel: email/chat/web/social/url/audio")

    from_addr: Optional[str] = None
    from_name: Optional[str] = None
    to: list[str] = Field(default_factory=list)
    cc: list[str] = Field(default_factory=list)
    reply_to: list[str] = Field(default_factory=list)
    return_path: Optional[str] = None
    sender: Optional[str] = None

    subject: Optional[str] = None
    date: Optional[datetime] = None
    date_raw: Optional[str] = None
    message_id: Optional[str] = None

    received_chain: list[ReceivedHop] = Field(default_factory=list)
    auth_results: AuthResults = Field(default_factory=AuthResults)

    headers: dict[str, list[str]] = Field(default_factory=dict)

    body_text: Optional[str] = None
    body_html: Optional[str] = None

    urls: list[UrlItem] = Field(default_factory=list)
    attachments: list[Attachment] = Field(default_factory=list)
    inline_images: list[InlineImage] = Field(default_factory=list)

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
    ocr_theme: Optional[str] = Field(None, description="Detected screenshot theme: 'light'|'dark'")
    sender_hint: Optional[str] = Field(None, description="Sender inferred from a chat header (@handle/phone)")
    turns: list[ChatTurn] = Field(default_factory=list, description="Chat bubbles by side (screenshots only)")
    ocr_boxes: list[OcrBox] = Field(default_factory=list, description="OCR text blocks, coordinates as fractions of the image")
    vietqr: list[dict] = Field(default_factory=list, description="Decoded VietQR / MoMo payment QR payloads")

    raw_size: int = 0
    parse_warnings: list[str] = Field(default_factory=list)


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


class Category(str, Enum):

    HEADER = "header"
    AUTH = "auth"
    URL = "url"
    ATTACHMENT = "attachment"
    CONTENT = "content"
    AI_AUTHORSHIP = "ai_authorship"
    SCAM = "scam"
    WEB = "web"
    BRAND = "brand"
    INTEL = "intel"
    OTHER = "other"


class Finding(Model):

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


class AuthorshipResult(Model):

    model_config = ConfigDict(use_enum_values=True, extra="ignore", validate_default=True)

    p_ai: float = Field(..., ge=0.0, le=1.0, description="Estimated P(text written by an LLM)")
    confidence: float = Field(..., ge=0.0, le=1.0)
    label: str = Field(..., description="'human', 'ai', or 'uncertain'")
    perplexity: Optional[float] = None
    burstiness: Optional[float] = None
    stylometry: dict[str, Any] = Field(default_factory=dict)
    signals: list[dict[str, Any]] = Field(default_factory=list)
    limitations: str = (
        "Probabilistic and evadable. Short texts, machine translation, and human-edited "
        "AI output all reduce reliability. Treat as a signal, not evidence."
    )


class IOC(Model):

    type: str = Field(..., description="'url' | 'domain' | 'ip' | 'email' | 'phone' | 'sha256'")
    value: str
    defanged: Optional[str] = None
    reputation: Optional[str] = Field(None, description="'malicious'|'suspicious'|'clean'|'unknown'|'unresolvable'")
    source: Optional[str] = Field(None, description="which analyzer/feed surfaced it")
    detail: Optional[str] = None


class Fact(Model):

    value: str = Field(..., description="The fact in a few words, original language")
    source: str = Field(..., description="id of the evidence block the quote is copied from")
    quote: str = Field(..., description="Short span copied character-for-character from that evidence")


class ChannelProfile(Model):

    channel_kind: Literal["fb_group", "fb_profile", "chotot_profile", "shop_page", "other"] = "other"
    name: Optional[Fact] = Field(None, description="Group, shop, or seller profile name")
    members_count: Optional[Fact] = Field(None, description="Member or follower count text, e.g. '120 thành viên'")
    posts_per_day: Optional[Fact] = Field(None, description="Posting activity text, e.g. '0 bài viết hôm nay'")
    created_or_active_since: Optional[Fact] = Field(None, description="Creation or join date, e.g. 'Tạo 03/2026'")
    badges: list[Fact] = Field(default_factory=list, description="Trust/status badges such as 'Tài khoản mới' or 'Đã khóa trang cá nhân'")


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
    source: str = Field(..., description="id of the evidence block the quote is copied from")
    quote: str = Field(..., description="Short verbatim span from seller/listing text (NEVER from a [right] buyer line)")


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
        description="Transaction type: electronics (laptop/phone/camera/tech), lodging (hotel/homestay/resort/villa booking), rental (room/apartment lease), or other",
    )
    product: Optional[Fact] = Field(None, description="Item for sale: model, specs, condition")
    asking_price: Optional[Fact] = Field(None, description="Price the seller asks for the item")
    deposit: Optional[Fact] = Field(None, description="Deposit / upfront payment the seller asks for")
    deposit_reason: Optional[Fact] = Field(
        None,
        description="Reason the seller gave for asking a deposit, e.g. 'cọc giữ máy cuối tuần qua lấy', 'cọc giữ phòng'",
    )
    payment_method: Optional[Fact] = Field(
        None, description="How payment happens: chuyển khoản trước, COD, gặp trực tiếp, ví điện tử…")
    bank_account_number: Optional[Fact] = Field(None, description="Receiving bank account number (STK)")
    bank_name: Optional[Fact] = Field(None, description="Bank of that account")
    account_holder: Optional[Fact] = Field(None, description="Name on the receiving account")
    seller_name: Optional[Fact] = Field(None, description="Name the seller uses")
    seller_contacts: list[Fact] = Field(default_factory=list, description="Phones, @handles, profile links")
    seller_claims: list[Fact] = Field(
        default_factory=list, description="What the seller asserts: ảnh thật, máy zin, còn bảo hành…")
    seller_requests: list[Fact] = Field(
        default_factory=list,
        description="What the seller asks the buyer to do: cọc trước, chuyển khoản ngoài sàn, gửi OTP, bấm link…")
    seller_verification_response: Optional[Fact] = Field(
        None,
        description="How the seller responded when asked to verify (cooperating vs evading/refusing/getting angry)",
    )
    manipulation_cues: list[ManipulationCue] = Field(
        default_factory=list,
        description="Grounded seller manipulation cues from the 6 fixed techniques; quote must be verbatim and NEVER from [right]",
    )
    channel_profile: Optional[ChannelProfile] = Field(
        None,
        description="Seller channel/group/profile metadata (name, member/follower count, posts/day, creation/join date, badges)",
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


class Verdict(str, Enum):
    BENIGN = "benign"
    SUSPICIOUS = "suspicious"
    LIKELY_PHISHING = "likely_phishing"


class SignalContribution(Model):

    signal: str
    category: Category
    raw_score: float = Field(..., description="0..100 signal strength before weighting")
    weight: float = Field(..., description="Config weight applied to this signal/category")
    contribution: float = Field(..., description="Points this signal added to the final score")
    detail: Optional[str] = None
    finding_ids: list[str] = Field(default_factory=list)


class AnalysisResult(Model):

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

    action: Literal["stop", "caution", "verify_and_cap"]
    title: str
    detail: str
    bank_name: Optional[str] = None
    account_number: Optional[str] = None
    account_holder: Optional[str] = None
    amount_vnd: Optional[int] = None
    qr_amount_vnd: Optional[int] = None
    purpose: Optional[str] = None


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
