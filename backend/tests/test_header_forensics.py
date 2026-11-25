"""Tests for HeaderForensicsAnalyzer on the INSTALLED-only stack.

We parse the real fixtures with the production parser and assert the analyzer:
- catches the spoof (SPF fail, From/Return-Path & Reply-To mismatch, display-name spoof,
  paypa1 lookalike) with at least one HIGH finding on spoofed_paypal.eml;
- stays quiet (no HIGH/CRITICAL) on benign_transactional.eml;
- always emits the graceful-degradation INFO note (optional auth deps are not installed);
- carries useful, machine-readable evidence.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from backend.detectors.analyzers.header_forensics import HeaderForensicsAnalyzer
from backend.core.config import Config
from backend.detectors.schema import Category, Severity
from backend.intake.parser import parse_file

FIXTURES = Path(__file__).parent / "fixtures"


def _run(name: str):
    analyzer = HeaderForensicsAnalyzer()
    artifact = parse_file(FIXTURES / name)
    findings = analyzer.analyze(artifact, Config())
    return {f.id: f for f in findings}, findings


def _has_high(findings) -> bool:
    return any(f.severity in (Severity.HIGH, Severity.CRITICAL) for f in findings)


# --------------------------------------------------------------------------- #
# Benign: must not raise a HIGH/CRITICAL alarm
# --------------------------------------------------------------------------- #
def test_benign_stays_quiet():
    by_id, findings = _run("benign_transactional.eml")
    assert not _has_high(findings), (
        "benign transactional mail should not trip any HIGH/CRITICAL finding: "
        f"{[f.id for f in findings if f.severity in (Severity.HIGH, Severity.CRITICAL)]}"
    )
    # No auth-fail or mismatch findings on aligned, all-pass mail.
    assert "HEADER_SPF_FAIL" not in by_id
    assert "HEADER_DMARC_FAIL" not in by_id
    assert "HEADER_FROM_RETURNPATH_MISMATCH" not in by_id
    assert "HEADER_LOOKALIKE_SENDER_DOMAIN" not in by_id
    # Path summary is still produced for context.
    assert "HEADER_RECEIVED_PATH" in by_id


# --------------------------------------------------------------------------- #
# Spoof: must fire multiple signals incl. at least one HIGH
# --------------------------------------------------------------------------- #
def test_spoof_flags_high():
    by_id, findings = _run("spoofed_paypal.eml")
    assert _has_high(findings), "spoofed PayPal mail must produce at least one HIGH finding"


def test_spoof_spf_and_dmarc_fail():
    by_id, _ = _run("spoofed_paypal.eml")
    assert "HEADER_SPF_FAIL" in by_id
    assert by_id["HEADER_SPF_FAIL"].category == Category.AUTH
    assert "HEADER_DMARC_FAIL" in by_id
    # DMARC fail on a brand-y From is HIGH.
    assert by_id["HEADER_DMARC_FAIL"].severity == Severity.HIGH


def test_spoof_return_path_mismatch():
    by_id, _ = _run("spoofed_paypal.eml")
    f = by_id.get("HEADER_FROM_RETURNPATH_MISMATCH")
    assert f is not None
    assert f.severity == Severity.MEDIUM
    assert f.evidence["from_domain"] == "paypa1-security.com"
    assert f.evidence["return_path_domain"] == "mailer-3xz.ru"


def test_spoof_reply_to_mismatch():
    by_id, _ = _run("spoofed_paypal.eml")
    f = by_id.get("HEADER_REPLYTO_MISMATCH")
    assert f is not None
    assert f.severity == Severity.MEDIUM
    assert f.evidence["reply_to_domain"] == "secure-verify-desk.com"


def test_spoof_display_name_and_lookalike():
    by_id, _ = _run("spoofed_paypal.eml")
    # Display-name "PayPal Security" while domain is paypa1-security.com -> HIGH spoof.
    spoof = by_id.get("HEADER_DISPLAY_NAME_BRAND_SPOOF")
    assert spoof is not None
    assert spoof.severity == Severity.HIGH
    assert spoof.evidence["brand"] == "paypal"

    # paypa1(-security) skeleton collapses '1'->'l' near 'paypal' -> lookalike HIGH.
    look = by_id.get("HEADER_LOOKALIKE_SENDER_DOMAIN")
    assert look is not None
    assert look.severity == Severity.HIGH
    assert look.evidence["brand"] == "paypal"
    assert look.evidence["edit_distance"] <= 2


# --------------------------------------------------------------------------- #
# Graceful degradation + evidence quality (contract requirements)
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("name", ["benign_transactional.eml", "spoofed_paypal.eml"])
def test_revalidation_skipped_note_present(name):
    by_id, _ = _run(name)
    note = by_id.get("HEADER_AUTH_REVALIDATION_SKIPPED")
    assert note is not None, "must emit exactly one INFO note when revalidation can't run"
    assert note.severity == Severity.INFO
    assert note.category == Category.AUTH
    assert "scop3[headers]" in (note.recommendation or "") + note.description


@pytest.mark.parametrize("name", ["benign_transactional.eml", "spoofed_paypal.eml"])
def test_never_raises_and_has_evidence(name):
    _, findings = _run(name)
    assert findings, "analyzer should always emit at least the path summary"
    for f in findings:
        assert f.analyzer == "header_forensics"
        assert isinstance(f.evidence, dict)
    # Path summary carries structured hop data.
    path = next(f for f in findings if f.id == "HEADER_RECEIVED_PATH")
    assert path.evidence["hop_count"] >= 1
    assert isinstance(path.evidence["hops"], list)


def test_path_summary_is_info_only_on_clean_chain():
    # Benign chain: public 198.51.100.24 <- public 203.0.113.10, monotonic time -> no timing anomaly.
    by_id, _ = _run("benign_transactional.eml")
    assert "HEADER_RECEIVED_NEGATIVE_DELAY" not in by_id
    assert "HEADER_RECEIVED_PRIVATE_ZIGZAG" not in by_id
