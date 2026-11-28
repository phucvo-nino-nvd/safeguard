"""Tests for the AI-authorship ensemble analyzer.

These run on the INSTALLED stack only: no transformers/torch (perplexity) and no
reachable LLM backend (judge). Everything asserted here must hold from the pure
statistical stylometry signals alone.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from detectors.analyzers.ai_authorship import AiAuthorshipAnalyzer
from core.config import Config
from detectors.schema import Category, Severity
from intake.schema import EmailArtifact
from intake.parser import parse_file
from detectors import judge as llm_judge

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def config() -> Config:
    # Defaults: perplexity + judge disabled -> statistical signals only.
    return Config()


def _authorship(name: str, config: Config) -> dict:
    art = parse_file(str(FIXTURES / name))
    analyzer = AiAuthorshipAnalyzer()
    findings = analyzer.analyze(art, config)
    assert len(findings) == 1
    return findings[0].evidence["authorship"]


# --------------------------------------------------------------------------- #
# Contract shape
# --------------------------------------------------------------------------- #
def test_analyzer_contract(config: Config) -> None:
    a = AiAuthorshipAnalyzer()
    assert a.name == "ai_authorship"
    assert a.category == Category.AI_AUTHORSHIP
    assert a.is_enabled(config) is True

    art = parse_file(str(FIXTURES / "ai_written_phish.eml"))
    findings = a.analyze(art, config)
    assert len(findings) == 1
    f = findings[0]
    assert f.id == "AI_AUTHORSHIP_LIKELY"
    assert f.analyzer == "ai_authorship"
    assert f.category == Category.AI_AUTHORSHIP.value
    # Soft signal: must never exceed MEDIUM.
    assert Severity(f.severity).rank <= Severity.MEDIUM.rank
    # Evidence carries the full authorship dict.
    au = f.evidence["authorship"]
    for key in ("p_ai", "confidence", "label", "stylometry", "signals", "limitations"):
        assert key in au
    assert 0.0 <= au["p_ai"] <= 1.0
    assert 0.0 <= au["confidence"] <= 1.0
    assert au["label"] in ("ai", "human", "uncertain")


# --------------------------------------------------------------------------- #
# Core requirement: AI text scores higher than benign, statistics only.
# --------------------------------------------------------------------------- #
def test_ai_written_scores_above_benign(config: Config) -> None:
    ai = _authorship("ai_written_phish.eml", config)
    benign = _authorship("benign_transactional.eml", config)

    # Only statistical signals should have run (no perplexity, no judge).
    names = {s["name"] for s in ai["signals"]}
    assert names <= {"burstiness", "stylometry"}
    assert ai.get("perplexity") is None
    assert ai.get("judge") is None

    # The star assertion.
    assert ai["p_ai"] > benign["p_ai"]
    assert ai["p_ai"] > 0.5  # polished AI phish clears the midpoint on stats alone


def test_ai_written_labelled_ai_at_medium(config: Config) -> None:
    art = parse_file(str(FIXTURES / "ai_written_phish.eml"))
    f = AiAuthorshipAnalyzer().analyze(art, config)[0]
    au = f.evidence["authorship"]
    assert au["label"] == "ai"
    assert au["p_ai"] >= 0.65
    assert Severity(f.severity) == Severity.MEDIUM
    # Useful evidence: the burstiness value and stylometric summary are present.
    assert au["burstiness"] is not None
    assert au["stylometry"]["boilerplate_hits"] >= 1


# --------------------------------------------------------------------------- #
# Benign must stay quiet: no HIGH/CRITICAL, not over-claimed.
# --------------------------------------------------------------------------- #
def test_benign_stays_quiet(config: Config) -> None:
    art = parse_file(str(FIXTURES / "benign_transactional.eml"))
    f = AiAuthorshipAnalyzer().analyze(art, config)[0]
    assert Severity(f.severity).rank < Severity.HIGH.rank
    au = f.evidence["authorship"]
    # Short natural note: must not be confidently labelled AI.
    assert au["label"] != "ai" or au["confidence"] < 0.4


def test_no_fixture_yields_high_or_critical(config: Config) -> None:
    for name in ("benign_transactional.eml", "spoofed_paypal.eml", "ai_written_phish.eml"):
        art = parse_file(str(FIXTURES / name))
        f = AiAuthorshipAnalyzer().analyze(art, config)[0]
        assert Severity(f.severity).rank <= Severity.MEDIUM.rank


# --------------------------------------------------------------------------- #
# Edge cases
# --------------------------------------------------------------------------- #
def test_empty_body_is_uncertain_low_confidence(config: Config) -> None:
    art = EmailArtifact(artifact_id="deadbeef")
    f = AiAuthorshipAnalyzer().analyze(art, config)[0]
    au = f.evidence["authorship"]
    assert au["label"] == "uncertain"
    assert au["confidence"] == pytest.approx(0.0, abs=1e-6)
    assert Severity(f.severity) == Severity.INFO
    assert au["limitations"]  # always populated


def test_short_text_lowers_confidence(config: Config) -> None:
    """Very short text -> low confidence, estimate shrunk toward the neutral prior."""
    benign = _authorship("benign_transactional.eml", config)
    ai = _authorship("ai_written_phish.eml", config)
    # The short note is judged far less confidently than the long body.
    assert benign["confidence"] < ai["confidence"]
    assert benign["confidence"] < 0.5


def test_does_not_mutate_artifact(config: Config) -> None:
    art = parse_file(str(FIXTURES / "ai_written_phish.eml"))
    before = art.model_dump_json()
    AiAuthorshipAnalyzer().analyze(art, config)
    assert art.model_dump_json() == before


def test_html_only_body_is_analysable(config: Config) -> None:
    html = (
        "<html><body>"
        "<p>Dear Valued Customer, we are reaching out to inform you that your "
        "account requires immediate attention.</p>"
        "<p>In order to ensure uninterrupted service, we kindly ask that you "
        "review the attached document at your earliest convenience.</p>"
        "<p>Should you have any questions, our support team remains available. "
        "We appreciate your prompt cooperation.</p>"
        "</body></html>"
    )
    art = EmailArtifact(artifact_id="html01", body_html=html)
    au = AiAuthorshipAnalyzer().analyze(art, config)[0].evidence["authorship"]
    assert au["stylometry"]["n_words"] > 20  # HTML was stripped and measured
    assert au["p_ai"] > 0.0


# --------------------------------------------------------------------------- #
# LLM judge degrades gracefully with no backend.
# --------------------------------------------------------------------------- #
def test_judge_unavailable_by_default(config: Config) -> None:
    # Default backend is 'ollama' with a localhost URL; available() is a cheap
    # probe (requests present) but judge() must return None with nothing listening.
    out = llm_judge.judge("some text", config)
    assert out is None or ("p_ai" in out)


def test_judge_disabled_leaves_no_judge_signal(config: Config) -> None:
    # With enable_judge False (default) the judge signal must be absent entirely.
    au = _authorship("ai_written_phish.eml", config)
    assert au["judge"] is None
    assert all(s["name"] != "judge" for s in au["signals"])


def test_judge_coerce_parses_messy_json() -> None:
    parsed = llm_judge._coerce('Here is my verdict: {"p_ai": 1.4, "phishing_intent": "0.9", "reasoning": "x"}')
    assert parsed is not None
    assert parsed["p_ai"] == 1.0  # clamped
    assert parsed["phishing_intent"] == 0.9
    assert llm_judge._coerce("not json at all") is None
    assert llm_judge._coerce('{"reasoning": "no p_ai here"}') is None


def test_an_uncertain_guess_is_not_a_risk_signal(config: Config, monkeypatch) -> None:
    a = AiAuthorshipAnalyzer()
    art = parse_file(str(FIXTURES / "benign_transactional.eml"))
    real = a._score
    monkeypatch.setattr(a, "_score", lambda text, c: real(text, c).model_copy(update={"p_ai": 0.5, "confidence": 0.78, "label": "uncertain"}))
    assert [f.severity for f in a.analyze(art, config)] == [Severity.INFO.value]
