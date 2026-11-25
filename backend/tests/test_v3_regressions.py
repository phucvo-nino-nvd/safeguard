"""Regression tests for defects found in the v3 adversarial review (keep them fixed)."""

from __future__ import annotations

import tempfile
import time
from pathlib import Path

from backend.detectors.analyzers.scam_patterns import ScamPatternsAnalyzer
from backend.core.config import load_config
from backend.intake.schema import SourceType
from backend.intake.main import extract_entities, ingest_text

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
    assert _sev("Correos: su paquete pendiente de entrega sera entregado manana. "
                "Consulte el estado en https://www.correos.es/track", "SCAM_PARCEL_SMISHING") != "high"


def test_legit_bank_alert_not_high():
    # a real bank alert ('verify your account') with an on-brand link -> not HIGH without a hard tell
    assert _sev("BBVA: Hemos detectado un movimiento sospechoso en tu cuenta. "
                "Verifica tu cuenta en https://www.bbva.es", "SCAM_BANK_OTP_BIZUM") != "high"


def test_real_smishing_still_high():
    art = ingest_text(Path("tests/fixtures/chat_smishing_correos.txt").read_text(encoding="utf-8"),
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
    urls = extract_entities("rnicrosoft-verify.com y paypa1.c0m y 1.99 EUR")["urls"]
    assert any("microsoft-verify.com" in u for u in urls)  # rn->m
    assert any("paypal.com" in u for u in urls)            # digit-TLD fix
    assert not any("1.99" in u for u in urls)              # price not a URL


# -- threat-intel robustness -------------------------------------------------
def test_snapshot_bootstrap_skips_malformed_line():
    from backend.verifiers.threat_intel import ThreatIntelStore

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


def test_phishstats_csv_keeps_comma_urls_whole():
    from backend.verifiers.threat_intel import ThreatIntelStore

    class _Resp:
        text = '"2026-01-01","5","https://login.fake/verify?ref=abc,uid=999","extra"\n'

    store = ThreatIntelStore(load_config())
    rows = list(store._parse_feed("phishstats", _Resp()))
    urls = [r[0] for r in rows if r[1] == "url"]
    assert "https://login.fake/verify?ref=abc,uid=999" in urls  # not truncated at the comma


# -- web_live peer-IP helper + SSRF resolve guard ----------------------------
def test_safe_resolve_rejects_private_and_peer_ip_is_graceful():
    from backend.detectors.analyzers.web_live import WebLiveAnalyzer, _peer_ip

    az = WebLiveAnalyzer()
    assert az._safe_resolve("127.0.0.1") is None        # loopback rejected
    assert az._safe_resolve("169.254.169.254") is None  # cloud metadata rejected
    assert az._safe_resolve("8.8.8.8") == ["8.8.8.8"]   # public literal ok
    assert _peer_ip(object()) is None                    # never raises on a non-response
