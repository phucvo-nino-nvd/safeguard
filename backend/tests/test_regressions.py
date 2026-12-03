"""Regression tests for defects found in adversarial review (keep them fixed)."""

from __future__ import annotations


from common.config import load_config
from common.schema import EmailArtifact, UrlItem
from roles.extractor.parser import _url_parts, parse_bytes
from detectors.url_analyzer import UrlAnalyzer

CFG = load_config()
AZ = UrlAnalyzer()
BRAND_SPOOF_IDS = {"URL_TYPOSQUAT", "URL_HOMOGLYPH_BRAND", "URL_BRAND_IN_SUBDOMAIN"}


def _url_ids(host: str, href: str, display: str | None = None) -> set[str]:
    art = EmailArtifact(
        artifact_id="t",
        urls=[UrlItem(href=href, display_text=display, source="html",
                      scheme=href.split("://")[0], host=host)],
    )
    return {f.id for f in AZ.analyze(art, CFG)}


# -- userinfo host parsing (parser.py _url_parts) ----------------------------
def test_userinfo_host_resolves_to_real_destination():
    assert _url_parts("https://paypal.com@evil.com/login") == ("https", "evil.com")
    assert _url_parts("http://a:b@10.0.0.1:8080/") == ("http", "10.0.0.1")


def test_ipv6_literal_host_parsed():
    assert _url_parts("https://[::1]:8443/x") == ("https", "[::1]")


# -- brand-owned domains must not false-positive (url_analyzer) --------------
def test_legitimate_brand_domains_do_not_flag_spoof():
    for host in ["office365.com", "outlook.office365.com", "aws.amazon.com",
                 "mail.google.com", "login.microsoftonline.com"]:
        assert not (_url_ids(host, f"https://{host}/x") & BRAND_SPOOF_IDS), host


def test_real_spoofs_still_flagged():
    spoof = _url_ids("paypal.com.secure-verify-desk.com",
                     "https://paypal.com.secure-verify-desk.com/login",
                     "https://www.paypal.com/verify")
    assert "URL_BRAND_IN_SUBDOMAIN" in spoof
    assert "URL_DISPLAY_HREF_MISMATCH" in spoof
    assert _url_ids("paypa1.com", "https://paypa1.com/x") & {"URL_HOMOGLYPH_BRAND", "URL_TYPOSQUAT"}


# -- SSRF guard (url_analyzer._host_is_internal) -----------------------------
def test_host_is_internal_blocks_private_and_metadata():
    assert UrlAnalyzer._host_is_internal("127.0.0.1") is True
    assert UrlAnalyzer._host_is_internal("169.254.169.254") is True   # cloud metadata
    assert UrlAnalyzer._host_is_internal("10.0.0.5") is True
    assert UrlAnalyzer._host_is_internal("8.8.8.8") is False          # public literal, no DNS


def test_redirect_resolution_follows_the_network_switch():
    art = EmailArtifact(artifact_id="t",
                        urls=[UrlItem(href="http://bit.ly/x", source="html", scheme="http", host="bit.ly")])
    off = CFG.model_copy(deep=True)
    off.assistant.allow_network = False
    assert not any(f.id.startswith("URL_REDIRECT") for f in AZ.analyze(art, off))
    on = {f.id: f.severity for f in AZ.analyze(art, CFG) if f.id.startswith("URL_REDIRECT")}
    assert on == {"URL_REDIRECT_ERROR": "info"}  # tests have no DNS: unresolvable is reported, never "internal"


# -- mixed timezone Received chain must not crash the parse (parser.py) ------
def test_mixed_timezone_received_chain_parses():
    raw = (b"Received: from a by b; Wed, 01 Jan 2020 10:00:00 +0000\r\n"
           b"Received: from c by d; Wed, 01 Jan 2020 09:00:00 -0000\r\n"
           b"From: x@y.com\r\nSubject: hi\r\n\r\nbody\r\n")
    art = parse_bytes(raw)  # must not raise
    assert art.received_chain[0].delay_seconds == 3600.0
