"""Tests for phone & bank-account threat intel, ChannelProfile extraction/trust, and Places API fallback."""

from __future__ import annotations

import json
import sqlite3
from datetime import date

import pytest
from fastapi.testclient import TestClient

import assessor.main as am
import common.main as feeds_api
import extractor.main as ex
from api.main import app
from common.threat_feeds import (
    SNAPSHOT_SEED_VERSION,
    ThreatIntelStore,
    normalize_bank_account,
    normalize_phone,
)
from core import settings_store
from core.config import Config
from detectors import live_intel
from detectors.analyzers.threat_intel import ThreatIntelAnalyzer
from detectors.main import _detect_channel_trust, detect_transaction
from detectors.schema import Severity
from extractor.schema import ChannelProfile, Fact, TransactionFacts
from intake.main import ingest_text
from intake.schema import SourceType
from investigator.client import MockLlmClient
from investigator.schema import ChatResult
from store.main import SessionStore


def F(value, quote=None, source="e1"):  # noqa: N802
    return Fact(value=value, source=source, quote=quote or value)


def _cfg(tmp_path) -> Config:
    cfg = Config()
    cfg.threat_intel.db_path = str(tmp_path / "intel.sqlite")
    cfg.assistant.db_path = str(tmp_path / "sessions.sqlite")
    return cfg


def _case(tmp_path, facts=None, texts=("Bán iPhone 13 giá 10tr",)):
    cfg = _cfg(tmp_path)
    st = SessionStore(cfg)
    st.connect()
    sid = st.create_session()["id"]
    for i, t in enumerate(texts, 1):
        st.add_attachment(sid, f"e{i}", f"f{i}.txt", "text", text=t)
    if facts is not None:
        st.add_facts(sid, facts.based_on, facts.model_dump_json(), "m")
    return cfg, st, sid


# --------------------------------------------------------------------------- #
# 1. ThreatIntelStore: phone & bank_account normalization, lookup, upgrade
# --------------------------------------------------------------------------- #
def test_phone_and_bank_normalization_helpers():
    assert normalize_phone("0999 888 777") == "0999888777"
    assert normalize_phone("+84 999-888-777") == "0999888777"
    assert normalize_phone("84999888777") == "0999888777"
    assert normalize_phone("+1 555 123 4567") == "+15551234567"

    assert normalize_bank_account("vcb:0000 1111 2222") == ("000011112222", "vcb")
    assert normalize_bank_account("0000-1111-2222", "Ngân hàng Ngoại thương") == ("000011112222", "vcb")
    assert normalize_bank_account("888800009999", "MB Bank") == ("888800009999", "mb")
    assert normalize_bank_account("190000008888", "970407") == ("190000008888", "tcb")


def test_store_bootstraps_real_snapshot_and_isolates_banks(tmp_path):
    cfg = _cfg(tmp_path)
    store = ThreatIntelStore(cfg)
    try:
        assert store.lookup_phone("+84 999 888 777")["reputation"] == "malicious"
        assert store.lookup_phone("0900.123.456")["reputation"] == "malicious"
        assert store.lookup_phone("1900 9988")["reputation"] == "malicious"
        assert store.lookup_phone("0912345678")["reputation"] == "unknown"

        # Bank-scoped entry: matches same bank or bankless lookup, NOT another bank
        assert store.lookup_bank_account("0000 1111 2222", bank="Vietcombank")["reputation"] == "malicious"
        assert store.lookup_bank_account("000011112222", bank="970436")["reputation"] == "malicious"
        assert store.lookup_bank_account("000011112222")["reputation"] == "malicious"
        assert store.lookup_bank_account("000011112222", bank="Techcombank")["reputation"] == "unknown"

        # Bankless entry: matches any bank
        assert store.lookup_bank_account("999988887777", bank="ACB")["reputation"] == "malicious"
        assert store.lookup_bank_account("888800009999", bank="MB Bank")["reputation"] == "malicious"
        assert store.lookup_bank_account("190000008888", bank="TCB")["reputation"] == "malicious"
    finally:
        store.close()


def test_store_upgrades_pre_v2_db_preserving_existing_entries(tmp_path):
    cfg = _cfg(tmp_path)
    db_file = tmp_path / "intel.sqlite"
    conn = sqlite3.connect(str(db_file))
    conn.executescript(
        """
        CREATE TABLE indicators (
            value TEXT NOT NULL, kind TEXT NOT NULL, verdict TEXT NOT NULL,
            source TEXT NOT NULL, added TEXT NOT NULL, PRIMARY KEY (value, source)
        );
        CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT);
        INSERT INTO indicators VALUES ('custom-scam.vn', 'domain', 'malicious', 'manual-sync', '2026-01-01T00:00:00Z');
        """
    )
    conn.commit()
    conn.close()

    store = ThreatIntelStore(cfg)
    try:
        assert store.lookup_domain("custom-scam.vn")["reputation"] == "malicious"
        assert store.lookup_phone("0999888777")["reputation"] == "malicious"
        assert store.lookup_bank_account("000011112222", bank="VCB")["reputation"] == "malicious"
        ver = store.connect().execute("SELECT value FROM meta WHERE key='snapshot_seed_version'").fetchone()
        assert ver == (SNAPSHOT_SEED_VERSION,)
    finally:
        store.close()


# --------------------------------------------------------------------------- #
# 2. POST /feeds/report endpoint
# --------------------------------------------------------------------------- #
def test_feeds_report_endpoint(tmp_path, monkeypatch):
    cfg = _cfg(tmp_path)
    monkeypatch.setattr(settings_store, "CONFIG", cfg)
    client = TestClient(app)

    r_phone = client.post("/feeds/report", json={"kind": "phone", "value": "+84 911 222 333"})
    assert r_phone.status_code == 200
    assert r_phone.json()["status"] == "saved"
    assert r_phone.json()["value"] == "0911222333"

    r_bank = client.post("/feeds/report", json={
        "kind": "bank_account",
        "value": "1122 3344 5566",
        "bank": "Techcombank",
    })
    assert r_bank.status_code == 200
    assert r_bank.json()["value"] == "tcb:112233445566"

    r_bad = client.post("/feeds/report", json={"kind": "bank_account", "value": "123"})
    assert r_bad.status_code == 400

    r_bad_phone = client.post("/feeds/report", json={"kind": "phone", "value": "12345"})
    assert r_bad_phone.status_code == 400


# --------------------------------------------------------------------------- #
# 3. ThreatIntelAnalyzer._check_phones
# --------------------------------------------------------------------------- #
def test_check_phones_blacklist_and_prefixes_without_false_positives(tmp_path):
    cfg = _cfg(tmp_path)
    cfg.assistant.allow_network = False
    az = ThreatIntelAnalyzer()

    # Blacklisted +84 normalized + international non-VN + 1900
    art = ingest_text(
        "Liên hệ +84 999 888 777 hoặc +44 7700 900123 hoặc tổng đài 1900 5678",
        SourceType.CHAT,
    )
    art.phones = ["+84 999 888 777", "+44 7700 900123", "1900 5678"]
    findings = az.analyze(art, cfg)
    by_id = [f for f in findings if f.id in ("INTEL_MALICIOUS_PHONE", "INTEL_PHONE_ABNORMAL_PREFIX")]
    mal = [f for f in by_id if f.id == "INTEL_MALICIOUS_PHONE"]
    pref = [f for f in by_id if f.id == "INTEL_PHONE_ABNORMAL_PREFIX"]
    assert len(mal) == 1 and mal[0].severity == Severity.HIGH and mal[0].confidence == 0.85
    assert len(pref) == 2 and all(f.severity == Severity.LOW and f.confidence == 0.4 for f in pref)
    assert {f.evidence["reason"] for f in pref} == {"international_non_vn", "premium_1900"}

    # Clean VN prefixes must NEVER be flagged as abnormal prefix
    clean_art = ingest_text("SĐT hỗ trợ", SourceType.CHAT)
    clean_art.phones = [
        "0351234567", "0581234567", "0701234567", "0861234567", "0912345678",
        "+84912345678", "84912345678", "02838221234", "18001090",
    ]
    clean_findings = az.analyze(clean_art, cfg)
    assert not any(f.id == "INTEL_PHONE_ABNORMAL_PREFIX" for f in clean_findings)
    assert not any(f.id == "INTEL_MALICIOUS_PHONE" for f in clean_findings)


# --------------------------------------------------------------------------- #
# 4. ChannelProfile extraction, grounding, ungrounded dropping, carry-over
# --------------------------------------------------------------------------- #
def test_channel_profile_grounding_and_carry_over():
    ev = {
        "e1": "Nhóm Chợ iPhone Cũ Hà Nội · 120 thành viên · 0 bài viết hôm nay · Tạo 01/11/2026",
        "e2": "Bán iPhone 13 10tr",
    }
    reply = {
        "product": {"value": "iPhone 13", "source": "e2", "quote": "iPhone 13"},
        "channel_profile": {
            "channel_kind": "fb_group",
            "name": {"value": "Chợ iPhone Cũ Hà Nội", "source": "e1", "quote": "Chợ iPhone Cũ Hà Nội"},
            "members_count": {"value": "120 thành viên", "source": "e1", "quote": "120 thành viên"},
            "posts_per_day": {"value": "0 bài viết hôm nay", "source": "e1", "quote": "0 bài viết hôm nay"},
            "created_or_active_since": {"value": "01/11/2026", "source": "e1", "quote": "Tạo 01/11/2026"},
            "badges": [
                {"value": "Tài khoản mới", "source": "e1", "quote": "Tài khoản mới không có"},  # ungrounded
            ],
        },
    }
    facts1 = ex.extract(ev, MockLlmClient(Config(), [ChatResult(content=json.dumps(reply, ensure_ascii=False))]))
    assert "channel_profile" in facts1.ungrounded
    assert facts1.channel_profile is not None
    assert facts1.channel_profile.channel_kind == "fb_group"
    assert facts1.channel_profile.members_count.value == "120 thành viên"
    assert facts1.channel_profile.badges == []

    # Carry-over when a follow-up LLM reply omits channel_profile while e1 is still present
    facts2 = ex.extract(ev, MockLlmClient(Config(), [ChatResult(content="{}")]), previous=facts1)
    assert facts2.channel_profile is not None
    assert facts2.channel_profile.name.value == "Chợ iPhone Cũ Hà Nội"
    assert facts2.channel_profile.created_or_active_since.value == "01/11/2026"

    # When e1 is removed, ungrounded carried-over channel_profile drops cleanly
    facts3 = ex.extract({"e2": ev["e2"]}, MockLlmClient(Config(), [ChatResult(content="{}")]), previous=facts1)
    assert facts3.channel_profile is None


# --------------------------------------------------------------------------- #
# 5. detect_transaction CHANNEL_LOW_TRUST
# --------------------------------------------------------------------------- #
def test_detect_channel_trust_levels():
    today = date(2026, 11, 28)

    # Small + new FB group -> MEDIUM
    small_new_group = TransactionFacts(
        channel_profile=ChannelProfile(
            channel_kind="fb_group",
            name=F("Chợ Máy Rẻ"),
            members_count=F("120 thành viên"),
            created_or_active_since=F("Tạo 10/10/2026"),
        )
    )
    res_med = _detect_channel_trust(small_new_group, today=today)
    assert len(res_med) == 1 and res_med[0].id == "CHANNEL_LOW_TRUST"
    assert res_med[0].severity == Severity.MEDIUM

    # Single factor -> LOW
    single_factor = TransactionFacts(
        channel_profile=ChannelProfile(
            channel_kind="fb_group",
            members_count=F("300 thành viên"),
            created_or_active_since=F("Tạo 2022"),
        )
    )
    res_low = _detect_channel_trust(single_factor, today=today)
    assert len(res_low) == 1 and res_low[0].severity == Severity.LOW

    # Blank / locked FB profile -> MEDIUM
    blank_profile = TransactionFacts(
        channel_profile=ChannelProfile(
            channel_kind="fb_profile",
            members_count=F("12 bạn bè"),
            badges=[F("Đã khóa trang cá nhân"), F("Tài khoản mới")],
        )
    )
    res_prof = _detect_channel_trust(blank_profile, today=today)
    assert len(res_prof) == 1 and res_prof[0].severity == Severity.MEDIUM

    # Bare current year "2026" must NOT be falsely treated as < 90 days
    established_group = TransactionFacts(
        channel_profile=ChannelProfile(
            channel_kind="fb_group",
            name=F("Cộng đồng MacBook VN"),
            members_count=F("45.000 thành viên"),
            posts_per_day=F("30 bài viết hôm nay"),
            created_or_active_since=F("2026"),
        )
    )
    assert _detect_channel_trust(established_group, today=today) == []
    assert detect_transaction(established_group) == []

    # Relative & Vietnamese textual dates ("Đã tạo 5 ngày trước", "15 tháng 11, 2026")
    rel_group = TransactionFacts(
        channel_profile=ChannelProfile(
            channel_kind="fb_group",
            created_or_active_since=F("Đã tạo 5 ngày trước"),
        )
    )
    assert _detect_channel_trust(rel_group, today=today)[0].evidence["facts"]
    vi_date_group = TransactionFacts(
        channel_profile=ChannelProfile(
            channel_kind="fb_group",
            created_or_active_since=F("15 tháng 11, 2026"),
        )
    )
    assert "13 ngày" in _detect_channel_trust(vi_date_group, today=today)[0].description


# --------------------------------------------------------------------------- #
# 6. assess_case 2-tier bank_account_reputation
# --------------------------------------------------------------------------- #
def test_assess_case_bank_account_reputation_two_tiers(tmp_path, monkeypatch):
    # Tier 1: SQLite hit -> INTEL_MALICIOUS_BANK_ACCOUNT + stop gate + cleared from not_checked
    facts_hit = TransactionFacts(
        product=F("iPhone 14"),
        asking_price=F("10tr"),
        asking_price_vnd=10_000_000,
        payment_method=F("chuyển khoản trước"),
        bank_name=F("Vietcombank"),
        bank_account_number=F("000011112222", "STK 0000 1111 2222 VCB"),
        seller_name=F("Linh"),
        based_on=["e1"],
    )
    cfg, st, sid = _case(tmp_path / "t1", facts_hit, texts=("STK 0000 1111 2222 VCB",))
    cfg.assistant.allow_network = False
    a1 = am.assess_case(st, sid, cfg)
    st.close()
    assert any(f.id == "INTEL_MALICIOUS_BANK_ACCOUNT" and f.severity == Severity.HIGH for f in a1.findings)
    assert a1.transfer_gate is not None and a1.transfer_gate.action == "stop"
    assert "bank_account_reputation" not in a1.not_checked
    assert any(c.kind == "bank_account" and c.check == "bank_account_reputation" and c.status == "hit" for c in a1.checks)

    # Tier 2: Web search hit when not in SQLite -> INTEL_BANK_ACCOUNT_WEB_REPORT MEDIUM 0.45
    facts_web = TransactionFacts(
        product=F("iPhone 14"),
        asking_price=F("10tr"),
        asking_price_vnd=10_000_000,
        payment_method=F("gặp trực tiếp"),
        bank_name=F("ACB"),
        bank_account_number=F("445566778899", "STK 445566778899 ACB"),
        seller_name=F("Linh"),
        based_on=["e1"],
    )
    monkeypatch.setattr(
        am,
        "web_search",
        lambda q, c: [{"title": "Cảnh báo lừa đảo STK 445566778899", "url": "https://checkscam.vn/1", "snippet": "bóc phốt"}],
    )
    cfg2, st2, sid2 = _case(tmp_path / "t2", facts_web, texts=("STK 445566778899 ACB",))
    cfg2.assistant.allow_network = True
    cfg2.assistant.allow_web_search = True
    a2 = am.assess_case(st2, sid2, cfg2)
    st2.close()
    web_f = next(f for f in a2.findings if f.id == "INTEL_BANK_ACCOUNT_WEB_REPORT")
    assert web_f.severity == Severity.MEDIUM and web_f.confidence == 0.45
    assert "bank_account_reputation" not in a2.not_checked

    # Clean STK -> no_match, cleared from not_checked, score unaffected
    facts_clean = TransactionFacts(
        product=F("iPhone 14"),
        asking_price=F("10tr"),
        asking_price_vnd=10_000_000,
        payment_method=F("gặp trực tiếp"),
        bank_name=F("ACB"),
        bank_account_number=F("777766665555", "STK 777766665555"),
        seller_name=F("Linh"),
        based_on=["e1"],
    )
    cfg3, st3, sid3 = _case(tmp_path / "t3", facts_clean, texts=("Bán iPhone 14 gặp trực tiếp",))
    cfg3.assistant.allow_network = False
    a3 = am.assess_case(st3, sid3, cfg3)
    st3.close()
    assert a3.score == 0.0
    assert "bank_account_reputation" not in a3.not_checked
    assert any(c.kind == "bank_account" and c.status == "no_match" for c in a3.checks)

    # No STK -> bank_account_reputation remains in not_checked
    cfg4, st4, sid4 = _case(tmp_path / "t4", None, texts=("Bán iPhone 14",))
    cfg4.assistant.allow_network = False
    a4 = am.assess_case(st4, sid4, cfg4)
    st4.close()
    assert "bank_account_reputation" in a4.not_checked


# --------------------------------------------------------------------------- #
# 7. live_intel.place_search key priority & 403 handling
# --------------------------------------------------------------------------- #
def test_live_intel_place_search_key_priority_and_403(monkeypatch):
    live_intel._places.clear()
    monkeypatch.delenv("GOOGLE_PLACE_API_KEY", raising=False)
    monkeypatch.delenv("GOOGLE_VISION_API_KEY", raising=False)
    assert live_intel.place_search("171 Đặng Văn Bi") == ("not_checked", [])

    used_keys = []

    class _Resp:
        def __init__(self, status_code, payload=None):
            self.status_code = status_code
            self._payload = payload or {}

        def raise_for_status(self):
            raise AssertionError("should not raise for handled 403")

        def json(self):
            return self._payload

    def fake_post(url, json=None, headers=None, timeout=None):
        used_keys.append(headers["X-Goog-Api-Key"])
        return _Resp(403)

    monkeypatch.setattr(live_intel.requests, "post", fake_post)
    monkeypatch.setenv("GOOGLE_VISION_API_KEY", "vision-key")
    status, data = live_intel.place_search("query-vision-403")
    assert status == "tool_error"
    assert "GOOGLE_VISION_API_KEY" in data[0]["error"]
    assert used_keys[-1] == "vision-key"

    monkeypatch.setenv("GOOGLE_PLACE_API_KEY", "place-key")
    status2, data2 = live_intel.place_search("query-place-403")
    assert status2 == "tool_error"
    assert "GOOGLE_PLACE_API_KEY" in data2[0]["error"]
    assert used_keys[-1] == "place-key"
