"""Tests for AttachmentAnalyzer on the installed-only stack (no oletools, no python-magic).

Focus:
- The malicious fixture (ai_written_phish.eml, an .docm ZIP whose vbaProject.bin holds the
  ASCII markers AutoOpen + Shell) must yield a HIGH macro-autoexec finding via the
  dependency-free byte scan.
- The benign fixture (no attachments) stays quiet: only INFO, no HIGH/CRITICAL.
- Synthetic attachments exercise double-extension, type mismatch, and PDF active content.
- Findings carry useful evidence (sha256, size, detected type, extracted indicators).
"""

from __future__ import annotations

import hashlib

import pytest

from backend.detectors.analyzers.attachment_analyzer import AttachmentAnalyzer
from backend.core.config import Config
from backend.intake.schema import Attachment, EmailArtifact
from backend.detectors.schema import Severity
from backend.intake.parser import parse_file

FIXTURES = "tests/fixtures"


def _run(artifact: EmailArtifact) -> list:
    return AttachmentAnalyzer().analyze(artifact, Config())


def _severe(findings) -> bool:
    """True if any finding is HIGH or CRITICAL (severity is stored as a str value)."""
    return any(Severity(f.severity).rank >= Severity.HIGH.rank for f in findings)


def _mk_artifact(attachments: list[Attachment]) -> EmailArtifact:
    return EmailArtifact(artifact_id="test0000", attachments=attachments)


def _att(filename, content_type, data):
    return Attachment(
        filename=filename,
        content_type=content_type,
        size=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
        data=data,
    )


# --------------------------------------------------------------------------- #
# Real fixtures
# --------------------------------------------------------------------------- #
def test_ai_phish_docm_flags_macro_autoexec_high():
    art = parse_file(f"{FIXTURES}/ai_written_phish.eml")
    findings = _run(art)

    macro = [f for f in findings if f.id == "ATTACH_MACRO_AUTOEXEC"]
    assert macro, "expected an autoexec-macro HIGH finding for Invoice_Review.docm"
    f = macro[0]
    assert f.severity == Severity.HIGH
    # AutoOpen trigger and Shell primitive must appear in the extracted evidence.
    assert "AutoOpen" in f.evidence["autoexec_triggers"]
    assert "Shell" in f.evidence["suspicious_keywords"]
    # Evidence must carry the hash + size for triage.
    assert f.evidence["sha256"]
    assert f.evidence["size"] > 0
    # Detected as a zip (OOXML container) by our magic table.
    assert f.evidence["detected_type"] == "zip"


def test_ai_phish_reports_degraded_capabilities():
    # oletools / python-magic are not installed in this environment.
    art = parse_file(f"{FIXTURES}/ai_written_phish.eml")
    findings = _run(art)
    assert any(f.id == "ATTACH_DEGRADED" for f in findings)


def test_benign_has_no_attachments_and_stays_quiet():
    art = parse_file(f"{FIXTURES}/benign_transactional.eml")
    findings = _run(art)
    assert [f.id for f in findings] == ["ATTACH_NONE"]
    assert all(f.severity == Severity.INFO for f in findings)
    assert not _severe(findings)


def test_spoofed_paypal_no_attachment_findings_are_severe():
    art = parse_file(f"{FIXTURES}/spoofed_paypal.eml")
    findings = _run(art)
    assert not _severe(findings)


# --------------------------------------------------------------------------- #
# Synthetic attachments
# --------------------------------------------------------------------------- #
def test_double_extension_pe_is_high():
    data = b"MZ\x90\x00" + b"\x00" * 60  # PE magic
    art = _mk_artifact([_att("invoice.pdf.exe", "application/pdf", data)])
    findings = _run(art)
    ids = {f.id for f in findings}
    assert "ATTACH_DOUBLE_EXTENSION" in ids
    dbl = next(f for f in findings if f.id == "ATTACH_DOUBLE_EXTENSION")
    assert dbl.severity == Severity.HIGH
    assert dbl.evidence["extension_chain"] == ["pdf", "exe"]


def test_type_mismatch_pe_masquerading_as_pdf():
    data = b"MZ\x90\x00" + b"\x00" * 60
    art = _mk_artifact([_att("statement.pdf", "application/pdf", data)])
    findings = _run(art)
    mm = [f for f in findings if f.id == "ATTACH_TYPE_MISMATCH"]
    assert mm and mm[0].severity == Severity.HIGH
    assert mm[0].evidence["actual_magic"] == "pe"
    assert "pdf" in mm[0].evidence["expected_magic"]


def test_pdf_active_content_openaction():
    data = b"%PDF-1.7\n/OpenAction << /S /JavaScript /JS (app.alert(1)) >>\n%%EOF"
    art = _mk_artifact([_att("doc.pdf", "application/pdf", data)])
    findings = _run(art)
    pdf = [f for f in findings if f.id == "ATTACH_PDF_ACTIVE_CONTENT"]
    assert pdf and pdf[0].severity == Severity.HIGH
    assert "/OpenAction" in pdf[0].evidence["pdf_tokens"]


def test_empty_attachment_is_low_and_skips():
    art = _mk_artifact([Attachment(filename="empty.pdf", content_type="application/pdf",
                                   size=0, sha256=None, data=None)])
    findings = _run(art)
    assert any(f.id == "ATTACH_EMPTY_OR_TRUNCATED" for f in findings)


def test_inventory_records_hash_and_type():
    data = b"%PDF-1.4\nhello\n%%EOF"
    art = _mk_artifact([_att("clean.pdf", "application/pdf", data)])
    findings = _run(art)
    inv = next(f for f in findings if f.id == "ATTACH_INVENTORY")
    assert inv.evidence["detected_type"] == "pdf"
    assert inv.evidence["sha256"] == hashlib.sha256(data).hexdigest()
    # A clean PDF must not produce any HIGH/CRITICAL noise.
    assert not _severe(findings)


def test_never_raises_on_garbage_bytes():
    art = _mk_artifact([_att("weird.docx", "application/octet-stream", b"PK\x03\x04garbage")])
    # Should degrade to an unreadable-zip LOW note, not raise.
    findings = _run(art)
    assert any(f.id in ("ATTACH_ZIP_UNREADABLE", "ATTACH_INVENTORY") for f in findings)


if __name__ == "__main__":
    pytest.main([__file__, "-q"])
