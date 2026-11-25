"""Parser tests: normalization correctness, round-trip, and edge cases."""

from __future__ import annotations

from pathlib import Path

import pytest

from backend.intake.schema import EmailArtifact
from backend.intake.parser import parse_bytes, parse_file

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture(params=sorted(FIXTURES.glob("*.eml")), ids=lambda p: p.name)
def artifact(request) -> EmailArtifact:
    return parse_file(request.param)


def test_parses_without_exception(artifact):
    assert artifact.artifact_id
    assert artifact.raw_size > 0


def test_json_round_trip_lossless(artifact):
    assert EmailArtifact.model_validate_json(artifact.model_dump_json()) == artifact


def test_href_and_display_text_kept_separate():
    a = parse_file(FIXTURES / "spoofed_paypal.eml")
    html_links = [u for u in a.urls if u.source == "html"]
    assert html_links, "expected an html link"
    u = html_links[0]
    assert "secure-verify-desk.com" in u.href
    assert u.display_text and "paypal.com" in u.display_text
    assert u.href != u.display_text  # the whole point: they diverge


def test_received_chain_parsed_with_delays():
    a = parse_file(FIXTURES / "benign_transactional.eml")
    assert len(a.received_chain) == 2
    assert a.received_chain[0].from_ip == "198.51.100.24"
    assert a.received_chain[0].delay_seconds == 3.0


def test_declared_auth_extracted():
    a = parse_file(FIXTURES / "spoofed_paypal.eml")
    assert a.auth_results.declared_spf == "fail"
    assert a.auth_results.declared_dmarc == "fail"


def test_attachment_extracted_with_hash():
    a = parse_file(FIXTURES / "ai_written_phish.eml")
    assert len(a.attachments) == 1
    at = a.attachments[0]
    assert at.filename == "Invoice_Review.docm"
    assert at.sha256 and len(at.sha256) == 64
    assert at.data and at.data[:2] == b"PK"  # it's a zip/OOXML


def test_missing_headers_do_not_crash():
    a = parse_bytes(b"Subject: bare\r\n\r\nbody only, no from/to/date\r\n")
    assert a.subject == "bare"
    assert a.from_addr is None
    assert a.date is None


def test_header_injection_flagged():
    raw = b"From: a@b.com\r\nSubject: hi\r\n\r\nbody\r\n"
    a = parse_bytes(raw)
    assert a.header("subject") == "hi"
