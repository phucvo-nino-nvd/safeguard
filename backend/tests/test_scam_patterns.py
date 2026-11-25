"""Tests for ScamPatternsAnalyzer (ES + EN messaging-scam scripts).

Runs on the INSTALLED base stack only (no optional deps). We assert:
  * the Correos parcel-smishing chat fixture -> SCAM_PARCEL_SMISHING at HIGH,
  * the 'hijo en apuros' chat fixture -> SCAM_FAMILY_IN_DISTRESS at HIGH,
  * the benign transactional shipping email stays quiet (no HIGH/CRITICAL),
  * findings carry actionable evidence (matched phrases, defanged links, MITRE refs),
  * the analyzer degrades gracefully (INFO, never raises) on empty input.
"""

from __future__ import annotations

from pathlib import Path

from backend.detectors.analyzers.scam_patterns import ScamPatternsAnalyzer
from backend.core.config import Config
from backend.intake.schema import EmailArtifact, SourceType
from backend.detectors.schema import Severity
from backend.intake.parser import parse_file
from backend.intake.main import ingest_text

FIXTURES = Path(__file__).parent / "fixtures"


def _run_chat(name: str):
    art = ingest_text((FIXTURES / name).read_text(encoding="utf-8"), SourceType.CHAT)
    return art, ScamPatternsAnalyzer().analyze(art, Config())


def _by_id(findings):
    return {f.id: f for f in findings}


# --------------------------------------------------------------------------- #
# Parcel smishing (Correos)
# --------------------------------------------------------------------------- #
def test_parcel_smishing_high():
    art, findings = _run_chat("chat_smishing_correos.txt")
    by = _by_id(findings)
    assert "SCAM_PARCEL_SMISHING" in by
    f = by["SCAM_PARCEL_SMISHING"]
    assert f.severity == Severity.HIGH
    # parcel brand + urgency + an OFF-brand link (an on-brand tracking link would not count)
    sigs = set(f.evidence["signals"])
    assert {"brand", "urgency", "offdomain"} <= sigs
    assert f.evidence["matched_phrases"], "must surface the matched script phrases"
    # link is defanged in evidence — a report must never render a live href
    assert any("hxxps://" in x or "[.]" in x for x in f.evidence["links_defanged"])
    # MITRE mapping present; chat channel -> mobile phishing technique
    assert f.attack_technique == "T1660"
    assert f.defense_ref == "D3-MA"


def test_parcel_offbrand_domain_detected():
    # correos.es-reprogramar-envio.com must register as NOT-Correos (registrable domain).
    art, findings = _run_chat("chat_smishing_correos.txt")
    f = _by_id(findings)["SCAM_PARCEL_SMISHING"]
    assert "offdomain" in set(f.evidence["signals"])


# --------------------------------------------------------------------------- #
# Family in distress ('hijo en apuros')
# --------------------------------------------------------------------------- #
def test_family_in_distress_high():
    art, findings = _run_chat("chat_familiar_apuros.txt")
    by = _by_id(findings)
    assert "SCAM_FAMILY_IN_DISTRESS" in by
    f = by["SCAM_FAMILY_IN_DISTRESS"]
    assert f.severity == Severity.HIGH
    # DNA of the script: kinship/new-number opener + Bizum money move + urgency
    assert f.evidence["kinship_claim"] or f.evidence["new_number_opener"]
    assert f.evidence["money_terms"], "the Bizum/amount ask must be captured"
    assert f.attack_technique == "T1660"


def test_family_in_distress_new_number_captured():
    art, findings = _run_chat("chat_familiar_apuros.txt")
    f = _by_id(findings)["SCAM_FAMILY_IN_DISTRESS"]
    assert f.evidence["new_number_opener"], "broken-phone/new-number opener should match"


# --------------------------------------------------------------------------- #
# Benign transactional email stays quiet
# --------------------------------------------------------------------------- #
def test_benign_transactional_no_high():
    art = parse_file(str(FIXTURES / "benign_transactional.eml"))
    findings = ScamPatternsAnalyzer().analyze(art, Config())
    assert all(
        f.severity not in (Severity.HIGH, Severity.CRITICAL) for f in findings
    ), f"benign shipping mail escalated: {[(f.id, f.severity) for f in findings]}"


# --------------------------------------------------------------------------- #
# Bilingual / additional families
# --------------------------------------------------------------------------- #
def test_bank_otp_english():
    text = (
        "Your account has been blocked due to a suspicious login. Verify your account "
        "and confirm your details now: https://secure-bank-verify.example.com/login"
    )
    art = ingest_text(text, SourceType.CHAT)
    findings = ScamPatternsAnalyzer().analyze(art, Config())
    by = _by_id(findings)
    assert "SCAM_BANK_OTP_BIZUM" in by
    assert by["SCAM_BANK_OTP_BIZUM"].severity in (Severity.HIGH, Severity.MEDIUM)


def test_investment_crypto():
    text = "Inversion garantizada en cripto, rentabilidad del 30% diaria. Escribeme."
    art = ingest_text(text, SourceType.CHAT)
    by = _by_id(ScamPatternsAnalyzer().analyze(art, Config()))
    assert "SCAM_INVESTMENT_CRYPTO" in by


def test_prize_lottery():
    text = "Has ganado un premio de la loteria. Reclama tu premio aqui: http://claim.example.com"
    art = ingest_text(text, SourceType.CHAT)
    by = _by_id(ScamPatternsAnalyzer().analyze(art, Config()))
    assert "SCAM_PRIZE_LOTTERY" in by


def test_fake_job_money_mule():
    text = "Oferta de trabajo desde casa, gana 300 EUR al dia sin experiencia. Escribe por WhatsApp."
    art = ingest_text(text, SourceType.CHAT)
    by = _by_id(ScamPatternsAnalyzer().analyze(art, Config()))
    assert "SCAM_FAKE_JOB" in by


# --------------------------------------------------------------------------- #
# Graceful degradation
# --------------------------------------------------------------------------- #
def test_empty_body_skips_gracefully():
    art = EmailArtifact(artifact_id="deadbeef", body_text=None)
    findings = ScamPatternsAnalyzer().analyze(art, Config())
    assert len(findings) == 1
    assert findings[0].id == "SCAM_PATTERNS_SKIPPED"
    assert findings[0].severity == Severity.INFO


def test_benign_plain_chat_quiet():
    text = "Hola! Quedamos manana a las 5 para tomar un cafe? Un abrazo."
    art = ingest_text(text, SourceType.CHAT)
    findings = ScamPatternsAnalyzer().analyze(art, Config())
    # No scam family should fire on an ordinary friendly message.
    scam = [f for f in findings if f.id.startswith("SCAM_") and f.severity != Severity.INFO]
    assert not scam, f"benign chat produced scam findings: {[f.id for f in scam]}"
