from __future__ import annotations

from pathlib import Path

from common.config import load_config
from common.schema import AnalysisResult
from roles.guardrail.main import analyze_file

FIXTURES = Path(__file__).parents[1] / "fixtures"


def test_phishing_mail_raises_high_findings_and_the_benign_one_none():
    cfg = load_config()
    worst = {p.name: {f.severity for f in analyze_file(p, cfg)[1].findings} for p in FIXTURES.glob("*.eml")}
    assert worst["benign_transactional.eml"] == {"info"}
    assert "high" in worst["spoofed_paypal.eml"] and "high" in worst["ai_written_phish.eml"]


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
