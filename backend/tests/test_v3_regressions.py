"""Regression tests for defects found in the v3 adversarial review (keep them fixed)."""

from __future__ import annotations

import tempfile
import time
from pathlib import Path

from roles.guardrail.scam_patterns import ScamPatternsAnalyzer
from common.config import load_config
from common.schema import SourceType
from roles.extractor.intake import extract_entities, ingest_text

CFG = load_config()
SP = ScamPatternsAnalyzer()


def _sev(text: str, fid: str):
    art = ingest_text(text, SourceType.CHAT)
    for f in SP.analyze(art, CFG):
        if f.id == fid:
            return f.severity if isinstance(f.severity, str) else f.severity.value
    return None


# -- scam-pattern false positives on legitimate messages ---------------------
def test_legit_courier_notice_not_high():
    # a real courier notice links to the courier's OWN domain -> not HIGH
    assert _sev("Viettel Post: Đơn hàng của bạn giao không thành công, chúng tôi sẽ giao lại vào ngày mai. "
                "Tra cứu tại https://viettelpost.com.vn/tra-cuu", "SCAM_PARCEL_SMISHING") != "high"


def test_legit_bank_alert_not_high():
    # a real bank alert ('verify your account') with an on-brand link -> not HIGH without a hard tell
    assert _sev("Vietcombank: Phát hiện giao dịch bất thường trên tài khoản của bạn. "
                "Vui lòng xác minh tài khoản tại https://www.vietcombank.com.vn", "SCAM_BANK_OTP") != "high"


def test_real_smishing_still_high():
    art = ingest_text(Path("tests/fixtures/chat_giao_hang_gia.txt").read_text(encoding="utf-8"),
                      SourceType.CHAT)
    f = next(x for x in SP.analyze(art, CFG) if x.id == "SCAM_PARCEL_SMISHING")
    assert (f.severity if isinstance(f.severity, str) else f.severity.value) == "high"


# -- ReDoS: adversarial delimiter-free token must not hang -------------------
def test_url_extraction_is_not_redos_prone():
    adversarial = "a." * 40000 + "!"  # 80k chars, the quadratic-backtracking trigger
    start = time.time()
    extract_entities(adversarial)
    assert time.time() - start < 1.0


def test_fuzzy_correction_survived_regex_hardening():
    urls = extract_entities("rnicrosoft-verify.com và paypa1.c0m và 1.99 USD")["urls"]
    assert any("microsoft-verify.com" in u for u in urls)  # rn->m
    assert any("paypal.com" in u for u in urls)            # digit-TLD fix
    assert not any("1.99" in u for u in urls)              # price not a URL


# -- threat-intel robustness -------------------------------------------------
def test_snapshot_bootstrap_skips_malformed_line():
    from common.threat_feeds import ThreatIntelStore

    with tempfile.TemporaryDirectory() as d:
        snap = Path(d) / "snap.jsonl"
        snap.write_text('{"value": 12345, "kind": "domain"}\n'          # non-string value
                        '{"value": "evil.example", "verdict": "malicious"}\n', encoding="utf-8")
        cfg = load_config()
        cfg.threat_intel.db_path = str(Path(d) / "t.sqlite")
        cfg.threat_intel.snapshot_path = str(snap)
        store = ThreatIntelStore(cfg)
        try:
            store.connect()  # must not raise on the bad line
            assert store.stats()["total"] == 1
            assert store.lookup_domain("evil.example")["reputation"] == "malicious"
        finally:
            store.close()


def test_intel_db_is_queried_once_and_iocs_reuse_its_lookups(monkeypatch):
    from roles.guardrail.main import analyze_artifact
    from common.threat_feeds import ThreatIntelStore
    from roles.extractor.intake import ingest_text
    from common.schema import SourceType

    with tempfile.TemporaryDirectory() as d:
        snap = Path(d) / "snap.jsonl"
        snap.write_text('{"value": "evil-shop.vn", "kind": "domain", "verdict": "malicious"}\n', encoding="utf-8")
        cfg = load_config()
        cfg.threat_intel.db_path = str(Path(d) / "t.sqlite")
        cfg.threat_intel.snapshot_path = str(snap)
        cfg.assistant.allow_network = False
        opened = []
        real = ThreatIntelStore.__init__
        monkeypatch.setattr(ThreatIntelStore, "__init__", lambda self, c: (opened.append(1), real(self, c))[1])

        result = analyze_artifact(ingest_text("Chuyển khoản tại https://evil-shop.vn/pay nhé", SourceType.CHAT), cfg)

    assert len(opened) == 1
    assert any(f.id == "INTEL_MALICIOUS_DOMAIN" for f in result.findings)
    reps = {(i.type, i.value): i.reputation for i in result.iocs}
    assert reps[("domain", "evil-shop.vn")] == "malicious"


def test_phishstats_csv_keeps_comma_urls_whole():
    from common.threat_feeds import ThreatIntelStore

    class _Resp:
        text = '"2026-01-01","5","https://login.fake/verify?ref=abc,uid=999","extra"\n'

    store = ThreatIntelStore(load_config())
    rows = list(store._parse_feed("phishstats", _Resp()))
    urls = [r[0] for r in rows if r[1] == "url"]
    assert "https://login.fake/verify?ref=abc,uid=999" in urls  # not truncated at the comma


# -- web_live peer-IP helper + SSRF resolve guard ----------------------------
def test_safe_resolve_rejects_private_and_peer_ip_is_graceful():
    from detectors.web_live import WebLiveAnalyzer, _peer_ip

    az = WebLiveAnalyzer()
    assert az._safe_resolve("127.0.0.1") is None        # loopback rejected
    assert az._safe_resolve("169.254.169.254") is None  # cloud metadata rejected
    assert az._safe_resolve("8.8.8.8") == ["8.8.8.8"]   # public literal ok
    assert _peer_ip(object()) is None                    # never raises on a non-response
