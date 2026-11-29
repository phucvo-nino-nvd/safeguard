"""Intake schema: the universal artifact every channel normalises to + OCR structures.

Ported from scop3.core.models / scop3.ingest.ocr_types."""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Literal, Optional

from pydantic import Field, field_serializer, field_validator

from core.schema import Model


class SourceType(str, Enum):
    """Channel an artifact came in on. Analyzers run the same regardless."""

    EMAIL = "email"
    CHAT = "chat"        # WhatsApp/SMS/Telegram/Messenger/IG DM screenshot
    WEB = "web"          # web-page screenshot
    SOCIAL = "social"    # social profile / post screenshot
    URL = "url"          # a bare URL pasted by the user
    AUDIO = "audio"      # recorded phone call / voice message


class AuthCheck(str, Enum):
    """Normalised outcome of an SPF/DKIM/DMARC evaluation."""

    PASS = "pass"
    FAIL = "fail"
    SOFTFAIL = "softfail"
    NEUTRAL = "neutral"
    NONE = "none"
    TEMPERROR = "temperror"
    PERMERROR = "permerror"
    NOT_CHECKED = "not_checked"


class ReceivedHop(Model):
    """One parsed ``Received:`` header, newest-first as they appear in the message."""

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
    """Authentication state, split into what the message *claims* vs. what we *revalidate*.

    ``declared_*`` come from ``Authentication-Results`` / ``Received-SPF`` headers already
    present in the message (which an attacker upstream can forge). ``verified_*`` are the
    results Scop3 computed independently. Divergence between the two is itself signal.
    """

    # As declared by the receiving infrastructure (trust the last trusted hop only).
    declared_spf: AuthCheck = AuthCheck.NOT_CHECKED
    declared_dkim: AuthCheck = AuthCheck.NOT_CHECKED
    declared_dmarc: AuthCheck = AuthCheck.NOT_CHECKED
    authentication_results_raw: list[str] = Field(default_factory=list)
    arc_raw: list[str] = Field(default_factory=list)
    received_spf_raw: list[str] = Field(default_factory=list)

    # Independently revalidated by Scop3 (may stay NOT_CHECKED when deps/network absent).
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
    """A URL as it appeared, keeping *href* and *displayed text* separate on purpose.

    The gap between where a link says it goes (display text) and where it actually goes
    (href) is one of the highest-signal phishing tells, so we never collapse the two.
    """

    href: str
    display_text: Optional[str] = None
    source: str = Field("html", description="'html', 'text', or 'header'")
    scheme: Optional[str] = None
    host: Optional[str] = None


class Attachment(Model):
    """A non-inline attachment. Raw bytes travel as base64 for lossless round-trip."""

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
    """An inline (``cid:``) image, kept distinct from real attachments."""

    content_id: Optional[str] = None
    filename: Optional[str] = None
    content_type: Optional[str] = None
    size: int = 0
    sha256: Optional[str] = None


class ChatTurn(Model):
    """Consecutive OCR lines on one side of a chat screenshot. Layout only — intake does not decide
    roles: in a screenshot the uploader took, ``left`` is the other party and ``right`` is the uploader."""

    side: Literal["left", "right", "center"]
    text: str


class OcrBox(Model):
    text: str
    x: float
    y: float
    w: float
    h: float


class EmailArtifact(Model):
    """Normalised, analyzer-ready representation of one message.

    Despite the name, this is the **universal** artifact: an ``.eml``, an OCR'd chat/social screenshot, a fetched
    web page, or a bare URL all normalise to this shape, so every analyzer runs unchanged over
    any channel. ``source_type`` records where it came from; channel-specific fields
    (``phones``, ``handles``, OCR metadata) stay empty for email.
    """

    artifact_id: str = Field(..., description="Stable id (sha256 of the raw message, truncated)")
    source_path: Optional[str] = None
    source_format: str = Field("eml", description="'eml', 'msg', 'image', 'url', 'html', 'audio'")
    source_type: SourceType = Field(SourceType.EMAIL, description="channel: email/chat/web/social/url/audio")

    # Envelope / addressing.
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

    # All raw headers, preserving order and multiplicity (name -> list of values).
    headers: dict[str, list[str]] = Field(default_factory=dict)

    body_text: Optional[str] = None
    body_html: Optional[str] = None

    urls: list[UrlItem] = Field(default_factory=list)
    attachments: list[Attachment] = Field(default_factory=list)
    inline_images: list[InlineImage] = Field(default_factory=list)

    # --- multichannel (OCR / chat / social); empty for plain email ---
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
    """One recognised text span. ``bbox`` is ``(x, y, w, h)`` with a top-left origin."""

    text: str
    bbox: tuple[int, int, int, int]
    conf: Optional[float] = None  # 0..1, or None when the engine gives no per-token score


@dataclass
class OcrResult:
    """Normalised OCR output for one image."""

    tokens: list[OcrToken] = field(default_factory=list)
    text: str = ""
    mean_confidence: Optional[float] = None
    engine: Optional[str] = None
    theme: str = "unknown"  # 'light' | 'dark' | 'unknown'
    warnings: list[str] = field(default_factory=list)
