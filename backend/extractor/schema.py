"""Extractor schema: grounded transaction facts read from a case's evidence."""

from __future__ import annotations

from typing import Optional

from pydantic import BaseModel, Field

from core.schema import Model
from detectors.schema import Finding


class Fact(Model):
    """One fact with provenance. ``quote`` must appear verbatim in evidence ``source``."""

    value: str = Field(..., description="The fact in a few words, original language")
    source: str = Field(..., description="id of the evidence block the quote is copied from")
    quote: str = Field(..., description="Short span copied character-for-character from that evidence")


class ExtractedFacts(Model):
    """What the LLM fills (its reply is constrained to this JSON schema). Not stated -> null / []."""

    product: Optional[Fact] = Field(None, description="Item for sale: model, specs, condition")
    asking_price: Optional[Fact] = Field(None, description="Price the seller asks for the item")
    deposit: Optional[Fact] = Field(None, description="Deposit / upfront payment the seller asks for")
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


class TransactionFacts(ExtractedFacts):
    """Extractor output: grounded facts + code-derived numbers + what this version was built from."""

    asking_price_vnd: Optional[int] = Field(None, description="Parsed from the quote by code, never by the LLM")
    deposit_vnd: Optional[int] = Field(None, description="Parsed from the quote by code, never by the LLM")
    based_on: list[str] = Field(default_factory=list, description="Evidence ids read for this version")
    ungrounded: list[str] = Field(
        default_factory=list, description="Fields dropped because their source/quote was not found")
    model: Optional[str] = None


class ExtractRequest(BaseModel):
    session_id: str = Field(..., description="The case: a session whose uploads are the evidence")


class FactsVersion(BaseModel):
    version: int = Field(..., description="1-based; each extraction of a session appends one")
    created: str
    facts: TransactionFacts
    findings: list[Finding] = Field(default_factory=list, description="detect_transaction(facts); recomputed, not stored")
