"""Tests for :class:`backend.detectors.analyzers.url_analyzer.UrlAnalyzer`.

Runs on the INSTALLED stack only (no network, no optional deps). Fixtures are
parsed through the real parser so the analyzer sees production-shaped data.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from backend.detectors.analyzers.url_analyzer import UrlAnalyzer
from backend.core.config import Config
from backend.detectors.schema import Category, Severity
from backend.intake.schema import UrlItem, EmailArtifact
from backend.intake.parser import parse_file

FIXTURES = Path(__file__).parent / "fixtures"


def _analyze(fixture: str) -> list:
    artifact = parse_file(FIXTURES / fixture)
    return UrlAnalyzer().analyze(artifact, Config())


def _ids(findings) -> set[str]:
    return {f.id for f in findings}


def _by_id(findings, fid: str):
    return [f for f in findings if f.id == fid]


# --------------------------------------------------------------------------- #
# Malicious: spoofed_paypal.eml
# --------------------------------------------------------------------------- #
def test_spoofed_paypal_flags_mismatch_and_brand_subdomain():
    findings = _analyze("spoofed_paypal.eml")
    ids = _ids(findings)
    assert "URL_DISPLAY_HREF_MISMATCH" in ids
    assert "URL_BRAND_IN_SUBDOMAIN" in ids
    highs = [f for f in findings if f.severity == Severity.HIGH.value]
    assert len(highs) >= 2, "expected multiple HIGH findings on the paypal spoof"


def test_spoofed_paypal_evidence_is_useful_and_defanged():
    findings = _analyze("spoofed_paypal.eml")
    mismatch = _by_id(findings, "URL_DISPLAY_HREF_MISMATCH")[0]
    ev = mismatch.evidence
    assert ev["href_domain"] == "secure-verify-desk.com"
    assert ev["displayed_domain"] == "paypal.com"
    # href in evidence must be defanged (no live link).
    assert "http://" not in ev["href"] and "https://" not in ev["href"]
    assert "hxxps://" in ev["href"]
    assert "[.]" in ev["href"]

    brand = _by_id(findings, "URL_BRAND_IN_SUBDOMAIN")[0]
    assert "paypal" in brand.evidence["brands_matched"]
    assert brand.evidence["registered_domain"] == "secure-verify-desk.com"
    assert "paypal" in brand.evidence["subdomain_labels"]


def test_spoofed_paypal_findings_are_url_category():
    findings = _analyze("spoofed_paypal.eml")
    assert findings
    assert all(f.category == Category.URL.value for f in findings)
    assert all(f.analyzer == "url_analyzer" for f in findings)


# --------------------------------------------------------------------------- #
# Malicious-ish: ai_written_phish.eml (young/lure domain, http not https)
# --------------------------------------------------------------------------- #
def test_ai_phish_flags_at_least_low_or_medium():
    findings = _analyze("ai_written_phish.eml")
    assert findings, "account-review-portal.co should not go unnoticed"
    # No brand lookalike here, but the lure-keyword domain must trip a signal.
    assert "URL_LURE_DOMAIN" in _ids(findings)
    ranks = {Severity.LOW.value, Severity.MEDIUM.value, Severity.HIGH.value,
             Severity.CRITICAL.value}
    assert any(f.severity in ranks for f in findings)


def test_ai_phish_lure_evidence():
    findings = _analyze("ai_written_phish.eml")
    lure = _by_id(findings, "URL_LURE_DOMAIN")[0]
    assert lure.evidence["registered_domain"] == "account-review-portal.co"
    assert len(lure.evidence["lure_tokens"]) >= 2


# --------------------------------------------------------------------------- #
# Benign: benign_transactional.eml (single same-domain link)
# --------------------------------------------------------------------------- #
def test_benign_stays_quiet():
    findings = _analyze("benign_transactional.eml")
    for f in findings:
        assert f.severity not in (Severity.HIGH.value, Severity.CRITICAL.value), (
            f"benign email raised {f.id} at {f.severity}"
        )


# --------------------------------------------------------------------------- #
# Redirect resolution stays OFF without explicit opt-in
# --------------------------------------------------------------------------- #
def test_no_network_findings_by_default():
    findings = _analyze("spoofed_paypal.eml")
    network_ids = {"URL_REDIRECT_LANDING", "URL_REDIRECT_ERROR",
                   "URL_REDIRECT_EXCESSIVE", "URL_REDIRECT_SKIPPED"}
    assert not (_ids(findings) & network_ids), "no network activity should occur by default"


def test_redirect_resolution_gated_and_never_dials_without_both_flags(monkeypatch):
    """Even with allow_network, resolve_redirects=False must not touch the network."""
    import backend.detectors.analyzers.url_analyzer as mod

    def _boom(*a, **k):  # any network call is a test failure
        raise AssertionError("network must not be touched")

    monkeypatch.setattr("requests.head", _boom, raising=False)
    cfg = Config()
    cfg.url.allow_network = True
    cfg.url.resolve_redirects = False  # only one flag on -> still offline
    artifact = parse_file(FIXTURES / "spoofed_paypal.eml")
    findings = UrlAnalyzer().analyze(artifact, cfg)  # must not raise
    assert "URL_REDIRECT_LANDING" not in _ids(findings)


# --------------------------------------------------------------------------- #
# Unit-level checks for individual heuristics via synthetic artifacts
# --------------------------------------------------------------------------- #
def _artifact_with(url: UrlItem) -> EmailArtifact:
    return EmailArtifact(artifact_id="test0000", urls=[url])


def test_userinfo_authority_disguise():
    art = _artifact_with(UrlItem(
        href="https://paypal.com@evil.example.com/login",
        scheme="https", host="evil.example.com", source="text",
    ))
    findings = UrlAnalyzer().analyze(art, Config())
    assert "URL_USERINFO_AUTHORITY" in _ids(findings)


def test_ip_host_flagged():
    art = _artifact_with(UrlItem(
        href="http://192.0.2.10/login", scheme="http", host="192.0.2.10", source="text",
    ))
    findings = UrlAnalyzer().analyze(art, Config())
    assert "URL_IP_HOST" in _ids(findings)


def test_shortener_flagged_medium():
    art = _artifact_with(UrlItem(
        href="https://bit.ly/abc123", scheme="https", host="bit.ly", source="text",
    ))
    findings = UrlAnalyzer().analyze(art, Config())
    sh = _by_id(findings, "URL_SHORTENER")
    assert sh and sh[0].severity == Severity.MEDIUM.value


def test_typosquat_flagged():
    art = _artifact_with(UrlItem(
        href="https://paypa1.com/login", scheme="https", host="paypa1.com", source="text",
    ))
    findings = UrlAnalyzer().analyze(art, Config())
    # paypa1 -> skeleton paypal (leet 1->l): homoglyph OR typosquat must fire HIGH.
    hi = {f.id for f in findings if f.severity == Severity.HIGH.value}
    assert hi & {"URL_HOMOGLYPH_BRAND", "URL_TYPOSQUAT"}


def test_dangerous_scheme_flagged():
    art = _artifact_with(UrlItem(
        href="data:text/html;base64,PHNjcmlwdD4=", scheme="data", host=None, source="text",
    ))
    findings = UrlAnalyzer().analyze(art, Config())
    assert "URL_DANGEROUS_SCHEME" in _ids(findings)


def test_dedupe_collapses_by_href():
    dup = UrlItem(href="https://order.example-store.com/x", scheme="https",
                  host="order.example-store.com", source="text")
    with_text = UrlItem(href="https://order.example-store.com/x", scheme="https",
                        host="order.example-store.com", source="html",
                        display_text="Track")
    assert len(UrlAnalyzer._dedupe([dup, with_text])) == 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(pytest.main([__file__, "-q"]))
