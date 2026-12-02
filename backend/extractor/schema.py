"""Extractor schema: grounded transaction facts read from a case's evidence."""

from __future__ import annotations

from typing import Literal, Optional

from pydantic import BaseModel, Field

from core.schema import Model
from detectors.schema import Finding


class Fact(Model):
    """One fact with provenance. ``quote`` must appear verbatim in evidence ``source``."""

    value: str = Field(..., description="The fact in a few words, original language")
    source: str = Field(..., description="id of the evidence block the quote is copied from")
    quote: str = Field(..., description="Short span copied character-for-character from that evidence")


class ChannelProfile(Model):
    """Seller channel/group/profile metadata observed in screenshots or listings."""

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
    """A grounded social-engineering / psychological manipulation tactic quoted from seller evidence."""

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
    """How likely the case plays out one known scam script, as judged by the classifier model."""

    family: ScamFamily
    probability: float = Field(..., ge=0, le=1)


class ExtractedFacts(Model):
    """What the LLM fills (its reply is constrained to this JSON schema). Not stated -> null / []."""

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
    """Extractor output: grounded facts + code-derived numbers + what this version was built from."""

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
