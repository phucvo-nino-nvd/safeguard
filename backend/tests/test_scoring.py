"""Risk-engine tests: bounds, monotonicity, verdict thresholds, attribution."""

from __future__ import annotations

from backend.core.config import load_config
from backend.detectors.schema import Category, Finding, Severity
from backend.assessor.main import RiskEngine, feature_vector


def _f(cat, sev, fid, conf=1.0):
    return Finding(id=fid, analyzer="t", category=cat, severity=sev, title=fid,
                   description="d", confidence=conf)


def _engine():
    return RiskEngine(load_config())


def test_empty_is_zero_benign():
    r = _engine().score([])
    assert r.score == 0.0 and r.verdict == "benign"


def test_score_is_bounded_0_100():
    many = [_f(Category.URL, Severity.CRITICAL, f"U{i}") for i in range(50)]
    r = _engine().score(many)
    assert 0.0 <= r.score <= 100.0


def test_monotonic_adding_findings_never_lowers_score():
    eng = _engine()
    base = [_f(Category.URL, Severity.MEDIUM, "U1")]
    s1 = eng.score(base).score
    s2 = eng.score(base + [_f(Category.HEADER, Severity.HIGH, "H1")]).score
    assert s2 >= s1


def test_verdict_thresholds():
    eng = _engine()
    assert eng.score([_f(Category.CONTENT, Severity.LOW, "C1")]).verdict == "benign"
    assert eng.score([
        _f(Category.ATTACHMENT, Severity.CRITICAL, "A1"),
        _f(Category.URL, Severity.HIGH, "U1"),
        _f(Category.HEADER, Severity.HIGH, "H1"),
    ]).verdict == "likely_phishing"


def test_attribution_sums_close_to_score():
    r = _engine().score([
        _f(Category.AUTH, Severity.HIGH, "A1"),
        _f(Category.URL, Severity.HIGH, "U1"),
        _f(Category.CONTENT, Severity.MEDIUM, "C1"),
    ])
    total = sum(c.contribution for c in r.contributions)
    assert abs(total - r.score) <= 0.5
    assert r.contributions == sorted(r.contributions, key=lambda c: c.contribution, reverse=True)


def test_confidence_scales_contribution():
    eng = _engine()
    full = eng.score([_f(Category.URL, Severity.HIGH, "U1", conf=1.0)]).score
    half = eng.score([_f(Category.URL, Severity.HIGH, "U1", conf=0.3)]).score
    assert full > half


def test_feature_vector_shape():
    feats = feature_vector([_f(Category.URL, Severity.HIGH, "U1")], load_config())
    assert feats["url_count"] == 1.0
    assert feats["url_maxsev"] == Severity.HIGH.rank
