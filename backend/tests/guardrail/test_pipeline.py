"""End-to-end pipeline tests: verdict ordering, status, authorship lift, round-trip."""

from __future__ import annotations

from pathlib import Path

from common.config import load_config
from common.schema import AnalysisResult
from roles.guardrail.main import analyze_file

FIXTURES = Path(__file__).parents[1] / "fixtures"


def _scores():
    cfg = load_config()
    out = {}
    for p in FIXTURES.glob("*.eml"):
        _, res = analyze_file(p, cfg)
        out[p.name] = res
    return out


def test_phish_outscores_benign():
    s = _scores()
    assert s["spoofed_paypal.eml"].score > s["benign_transactional.eml"].score
    assert s["ai_written_phish.eml"].score > s["benign_transactional.eml"].score


def test_verdicts():
    s = _scores()
    assert s["benign_transactional.eml"].verdict == "benign"
    assert s["spoofed_paypal.eml"].verdict == "likely_phishing"


def test_all_analyzers_ran():
    _, res = analyze_file(FIXTURES / "spoofed_paypal.eml")
    for name in ("url_analyzer", "scam_patterns", "platform_verify", "web_live", "threat_intel"):
        assert name in res.analyzer_status


def test_result_json_round_trip():
    _, res = analyze_file(FIXTURES / "spoofed_paypal.eml")
    assert AnalysisResult.model_validate_json(res.model_dump_json()) == res


def test_disabled_analyzer_is_skipped():
    cfg = load_config()
    cfg.analyzers.url_analyzer = False
    _, res = analyze_file(FIXTURES / "spoofed_paypal.eml", cfg)
    assert res.analyzer_status["url_analyzer"] == "skipped:disabled"
    assert not any(
        (f.category if isinstance(f.category, str) else f.category.value) == "url"
        for f in res.findings
    )
