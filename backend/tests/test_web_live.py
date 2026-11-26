"""Tests for the WebLiveAnalyzer.

The base install has network OFF, so these exercise (a) the ``WEB_LIVE_SKIPPED`` gate that
must fire on every artifact when ``web_live.allow_network`` is False, and (b) the pure helpers
that carry the detection logic — ``detect_credential_form``, ``is_external_action`` and
``decode_tracking_params`` — driven directly with strings so no egress is ever needed.
"""

from __future__ import annotations

from pathlib import Path

from detectors.analyzers.web_live import (
    WebLiveAnalyzer,
    decode_tracking_params,
    detect_credential_form,
    is_external_action,
)
from core.config import Config
from detectors.schema import Category, Severity
from intake.schema import SourceType
from intake.main import ingest_text, ingest_url

FIXTURES = Path(__file__).parent / "fixtures"


def _smishing_artifact():
    text = (FIXTURES / "chat_giao_hang_gia.txt").read_text(encoding="utf-8")
    return ingest_text(text, SourceType.CHAT)


# --------------------------------------------------------------------------- #
# Network-off gate
# --------------------------------------------------------------------------- #
def _offline() -> Config:
    cfg = Config()
    cfg.assistant.allow_network = False
    return cfg


def test_network_toggle_never_connects_to_the_suspicious_host(monkeypatch):
    calls = []
    monkeypatch.setattr(WebLiveAnalyzer, "_rdap_findings", lambda self, d, c: calls.append(("rdap", d)) or [])
    for probe in ("_crtsh_findings", "_tls_findings", "_fetch_findings"):
        monkeypatch.setattr(WebLiveAnalyzer, probe, lambda self, *a, p=probe: calls.append((p, a[0])) or [])
    WebLiveAnalyzer().analyze(ingest_url("https://jeeagency.vn/"), Config())
    assert calls == [("rdap", "jeeagency.vn"), ("_crtsh_findings", "jeeagency.vn")]


def test_skips_with_exactly_one_finding_when_network_off():
    art = _smishing_artifact()
    cfg = _offline()
    assert cfg.web_live.allow_network is False

    findings = WebLiveAnalyzer().analyze(art, cfg)

    assert len(findings) == 1
    f = findings[0]
    assert f.id == "WEB_LIVE_SKIPPED"
    assert f.severity == Severity.INFO
    assert f.category == Category.WEB
    assert f.analyzer == "web_live"
    assert "allow_network" in f.description


def test_skip_mentions_all_gated_capabilities():
    art = _smishing_artifact()
    f = WebLiveAnalyzer().analyze(art, _offline())[0]
    for word in ("DNS", "RDAP", "crt.sh", "TLS", "page"):
        assert word in f.description


def test_skips_even_with_no_urls():
    art = ingest_text("Chào bạn, tin này không có link.", SourceType.CHAT)
    findings = WebLiveAnalyzer().analyze(art, _offline())
    assert [f.id for f in findings] == ["WEB_LIVE_SKIPPED"]


def test_analyze_never_raises_and_is_readonly():
    art = ingest_url("https://viettelpost.vn-giaolai.com/thanh-toan")
    before = art.model_dump_json()
    findings = WebLiveAnalyzer().analyze(art, _offline())
    assert findings  # at least the skip finding
    assert art.model_dump_json() == before  # artifact untouched


def test_analyzer_contract_identity():
    a = WebLiveAnalyzer()
    assert a.name == "web_live"                 # equals a Config.analyzers toggle
    assert hasattr(Config().analyzers, "web_live")
    assert a.category == Category.WEB


# --------------------------------------------------------------------------- #
# detect_credential_form
# --------------------------------------------------------------------------- #
def test_detect_credential_form_password_input():
    html = '<form action="/login"><input type="password" name="p"></form>'
    assert detect_credential_form(html) is True


def test_detect_credential_form_login_field_names():
    html = '<form action="/x"><input name="username"><input name="passwd"></form>'
    assert detect_credential_form(html) is True


def test_detect_credential_form_benign_search_form():
    html = '<form action="/search"><input type="text" name="q"></form>'
    assert detect_credential_form(html) is False


def test_detect_credential_form_empty():
    assert detect_credential_form("") is False
    assert detect_credential_form("<p>no forms here</p>") is False


# --------------------------------------------------------------------------- #
# is_external_action
# --------------------------------------------------------------------------- #
def test_external_action_to_other_domain():
    assert is_external_action("https://evil-collect.com/steal", "login.mybank.com") is True


def test_internal_action_same_registrable_domain():
    assert is_external_action("https://secure.mybank.com/auth", "login.mybank.com") is False


def test_relative_action_is_internal():
    for action in ("/login", "#", "", "?next=1", "javascript:void(0)"):
        assert is_external_action(action, "mybank.com") is False


# --------------------------------------------------------------------------- #
# decode_tracking_params
# --------------------------------------------------------------------------- #
def test_decode_base64_redirect_param():
    import base64

    target = "https://evil-phish.example/login"
    token = base64.urlsafe_b64encode(target.encode()).decode().rstrip("=")
    url = f"https://safe-tracker.example/click?u={token}"
    decoded = decode_tracking_params(url)
    assert target in decoded


def test_decode_urlencoded_redirect_param():
    url = "https://t.example/r?url=https%3A%2F%2Fbad.example%2Fpay"
    assert "https://bad.example/pay" in decode_tracking_params(url)


def test_decode_ignores_non_redirect_params_and_plain_urls():
    assert decode_tracking_params("https://example.com/page?theme=dark&id=42") == []
    assert decode_tracking_params("https://example.com/page") == []


def test_decode_dedupes():
    url = "https://t.example/r?url=https%3A%2F%2Fbad.example%2Fp&redirect=https%3A%2F%2Fbad.example%2Fp"
    assert decode_tracking_params(url) == ["https://bad.example/p"]
