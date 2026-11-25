"""Tests for ContentNlpAnalyzer.

Runs on the INSTALLED stack only (no optional deps). We assert the analyzer flags the
right pretext families on the malicious fixtures, stays quiet (no HIGH/CRITICAL) on the
benign transactional fixture, and that findings carry actionable evidence.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from backend.detectors.analyzers.content_nlp import ContentNlpAnalyzer, _detect_language
from backend.core.config import Config
from backend.detectors.schema import Severity
from backend.intake.parser import parse_file

FIXTURES = Path(__file__).parent / "fixtures"


def _run(name: str):
    artifact = parse_file(str(FIXTURES / name))
    return ContentNlpAnalyzer().analyze(artifact, Config())


def _ids(findings):
    return {f.id for f in findings}


def _by_id(findings, fid):
    return next(f for f in findings if f.id == fid)


# --------------------------------------------------------------------------- #
# Contract basics
# --------------------------------------------------------------------------- #
def test_name_matches_config_toggle():
    a = ContentNlpAnalyzer()
    assert a.name == "content_nlp"
    assert a.is_enabled(Config()) is True


def test_read_only_does_not_mutate_artifact():
    artifact = parse_file(str(FIXTURES / "spoofed_paypal.eml"))
    before = artifact.model_dump_json()
    ContentNlpAnalyzer().analyze(artifact, Config())
    assert artifact.model_dump_json() == before


# --------------------------------------------------------------------------- #
# Language detection
# --------------------------------------------------------------------------- #
def test_language_detection_en_es():
    assert _detect_language(
        "We detected unusual activity on your account and you must verify it now"
    ) == "en"
    assert _detect_language(
        "Hemos detectado actividad inusual en tu cuenta y debes verificar tu identidad"
    ) == "es"
    assert _detect_language("hi") == "unknown"


# --------------------------------------------------------------------------- #
# Malicious: spoofed PayPal -> full pretext stack, HIGH
# --------------------------------------------------------------------------- #
def test_spoofed_paypal_is_high_with_full_stack():
    findings = _run("spoofed_paypal.eml")
    ids = _ids(findings)

    # Every core coercion family should fire.
    assert "CONTENT_CREDENTIAL_REQUEST" in ids
    assert "CONTENT_URGENCY" in ids
    assert "CONTENT_AUTHORITY_IMPERSONATION" in ids
    assert "CONTENT_THREAT" in ids
    assert "CONTENT_GENERIC_GREETING" in ids

    # Credential ask corroborated by other cues => HIGH.
    cred = _by_id(findings, "CONTENT_CREDENTIAL_REQUEST")
    assert cred.severity == Severity.HIGH.value

    # Overall at least one HIGH present.
    assert any(f.severity == Severity.HIGH.value for f in findings)

    # Evidence carries the matched phrases and detected language.
    assert cred.evidence["matched_phrases"], "expected matched phrases in evidence"
    assert cred.evidence["language"] == "en"


# --------------------------------------------------------------------------- #
# Malicious: AI-written phish -> financial + greeting + soft urgency, MEDIUM+
# --------------------------------------------------------------------------- #
def test_ai_written_phish_is_medium_plus():
    findings = _run("ai_written_phish.eml")
    ids = _ids(findings)

    assert "CONTENT_FINANCIAL_LURE" in ids
    assert "CONTENT_GENERIC_GREETING" in ids

    top = max((f.severity for f in findings),
              key=lambda s: Severity(s).rank)
    assert Severity(top).rank >= Severity.MEDIUM.rank, "expected MEDIUM or higher"

    # But it must NOT be escalated to a hard credential-phish HIGH.
    assert not any(
        f.severity == Severity.HIGH.value and f.id == "CONTENT_CREDENTIAL_REQUEST"
        for f in findings
    )

    fin = _by_id(findings, "CONTENT_FINANCIAL_LURE")
    assert "invoice" in " ".join(fin.evidence["matched_phrases"]).lower()


# --------------------------------------------------------------------------- #
# Benign: order shipped -> quiet, no HIGH/CRITICAL
# --------------------------------------------------------------------------- #
def test_benign_stays_quiet():
    findings = _run("benign_transactional.eml")
    real = [f for f in findings if f.severity != Severity.INFO.value]

    assert not any(
        f.severity in (Severity.HIGH.value, Severity.CRITICAL.value) for f in real
    ), f"benign mail escalated: {[(f.id, f.severity) for f in real]}"

    # No credential/authority/threat pretext should fire on a plain shipping notice.
    ids = _ids(findings)
    assert "CONTENT_CREDENTIAL_REQUEST" not in ids
    assert "CONTENT_AUTHORITY_IMPERSONATION" not in ids
    assert "CONTENT_THREAT" not in ids
    assert "CONTENT_GENERIC_GREETING" not in ids


# --------------------------------------------------------------------------- #
# Hidden text detection
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("style", [
    'style="display:none"',
    'style="color:#ffffff"',
    'style="opacity:0"',
    'style="font-size:0px"',
])
def test_hidden_text_flagged(style):
    from backend.intake.schema import EmailArtifact

    html = f"<html><body><p>Hello</p><span {style}>filter evasion payload</span></body></html>"
    artifact = EmailArtifact(
        artifact_id="test0001",
        body_text="Hello there, this is a normal visible message body for language detection.",
        body_html=html,
    )
    findings = ContentNlpAnalyzer().analyze(artifact, Config())
    hidden = [f for f in findings if f.id == "CONTENT_HIDDEN_TEXT"]
    assert hidden, f"hidden text not flagged for style {style!r}"
    assert hidden[0].severity == Severity.MEDIUM.value
    assert hidden[0].evidence["hidden_style_hits"]


# --------------------------------------------------------------------------- #
# Spanish bilingual coverage
# --------------------------------------------------------------------------- #
def test_spanish_cues_fire():
    from backend.intake.schema import EmailArtifact

    body = (
        "Estimado cliente, hemos detectado actividad inusual en tu cuenta. "
        "Debes verificar tu identidad inmediatamente o tu cuenta ha sido bloqueada "
        "de forma permanente. Introduce tu contraseña para confirmar."
    )
    artifact = EmailArtifact(artifact_id="es000001", body_text=body)
    findings = ContentNlpAnalyzer().analyze(artifact, Config())
    ids = _ids(findings)
    assert "CONTENT_CREDENTIAL_REQUEST" in ids
    assert "CONTENT_URGENCY" in ids
    assert "CONTENT_GENERIC_GREETING" in ids
    cred = _by_id(findings, "CONTENT_CREDENTIAL_REQUEST")
    assert cred.evidence["language"] == "es"


# --------------------------------------------------------------------------- #
# Graceful degradation: embeddings skipped when dep absent
# --------------------------------------------------------------------------- #
def test_embeddings_degrades_gracefully():
    try:
        import sentence_transformers  # type: ignore  # noqa: F401
        pytest.skip("sentence-transformers installed; skip-note not expected")
    except ImportError:
        pass
    findings = _run("spoofed_paypal.eml")
    skip = [f for f in findings if f.id == "CONTENT_EMBEDDINGS_SKIPPED"]
    assert skip, "expected an INFO note that embeddings were skipped"
    assert skip[0].severity == Severity.INFO.value
    assert skip[0].evidence["missing_dependency"] == "sentence-transformers"


def test_empty_body_returns_no_findings():
    from backend.intake.schema import EmailArtifact

    artifact = EmailArtifact(artifact_id="empty001", body_text="", body_html=None)
    assert ContentNlpAnalyzer().analyze(artifact, Config()) == []
