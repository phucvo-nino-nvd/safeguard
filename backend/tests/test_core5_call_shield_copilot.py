"""Tests for Issue #7 (Core #5): Call-Shield Audio Intake + Active Verification Copilot + TXN_EVADES_VERIFICATION."""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

import assessor.main as am
import extractor.main as ex
import intake.main as im
from api.main import app
from assessor.copilot import build_verification_kit
from assessor.schema import Check
from core.config import Config
from detectors.main import detect_transaction
from detectors.schema import Severity
from extractor.schema import Fact, TransactionFacts
from intake.audio import MAX_AUDIO_BYTES, ingest_audio, transcribe_audio
from intake.schema import SourceType
from investigator.client import MockLlmClient
from investigator.schema import ChatResult
from store.main import SessionStore


def F(value, quote=None, source="e1"):  # noqa: N802
    return Fact(value=value, source=source, quote=quote or value)


def _cfg(tmp_path, *, allow_network: bool = False) -> Config:
    cfg = Config()
    cfg.threat_intel.db_path = str(tmp_path / "intel.sqlite")
    cfg.assistant.db_path = str(tmp_path / "sessions.sqlite")
    cfg.assistant.allow_network = allow_network
    cfg.assistant.allow_web_search = False
    return cfg


class _FakeResp:
    def __init__(self, status_code: int, payload: dict):
        self.status_code = status_code
        self._payload = payload

    def json(self) -> dict:
        return self._payload

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            import requests

            raise requests.HTTPError(f"HTTP {self.status_code}")


# --------------------------------------------------------------------------- #
# 1. Audio validation & transcribe_audio error handling
# --------------------------------------------------------------------------- #
def test_audio_validation_errors(tmp_path):
    cfg = _cfg(tmp_path, allow_network=True)

    with pytest.raises(ValueError, match="rỗng"):
        transcribe_audio(b"", "call.mp3", cfg)

    with pytest.raises(ValueError, match="15MB"):
        transcribe_audio(b"0" * (MAX_AUDIO_BYTES + 1), "call.mp3", cfg)

    with pytest.raises(ValueError, match="Định dạng âm thanh"):
        transcribe_audio(b"not-an-audio-header", "notes.txt", cfg, content_type="text/plain")

    offline_cfg = _cfg(tmp_path, allow_network=False)
    with pytest.raises(RuntimeError, match="kết nối mạng"):
        transcribe_audio(b"ID3dummy", "call.mp3", offline_cfg)

    with pytest.raises(RuntimeError, match="OPENROUTER_API_KEY"):
        transcribe_audio(b"ID3dummy", "call.mp3", cfg)


# --------------------------------------------------------------------------- #
# 2. ingest_audio + POST /cases/{sid}/evidence + assess_case
# --------------------------------------------------------------------------- #
def test_ingest_audio_and_end_to_end_evidence_assess(tmp_path, monkeypatch):
    cfg = _cfg(tmp_path, allow_network=True)
    monkeypatch.setenv("OPENROUTER_API_KEY", "test-or-key")

    transcript = (
        "```\n"
        "[left] Alo anh lấy ThinkPad X1 Carbon thì cọc trước 500k qua 0912345678 nhé.\n"
        "[left] Địa chỉ shop ở 123 Lê Thanh Nghị, Hai Bà Trưng, Hà Nội, link shop https://fake-shop.example/x1\n"
        "[right] Em ở 99 Nguyễn Trãi, Thanh Xuân, Hà Nội, anh quay video clip máy được không?\n"
        "[left] Không tin thì thôi, khỏi mua, camera hỏng rồi.\n"
        "```"
    )
    captured: dict = {}

    def _fake_post(url, headers=None, json=None, timeout=None):
        captured["url"] = url
        captured["json"] = json
        return _FakeResp(200, {"choices": [{"message": {"content": transcript}}]})

    monkeypatch.setattr("intake.audio.requests.post", _fake_post)

    wav_bytes = b"RIFF\x24\x00\x00\x00WAVEfmt "
    art = ingest_audio(wav_bytes, "call_recording.wav", cfg, content_type="audio/wav")

    assert art.source_type == SourceType.AUDIO
    assert art.source_format == "audio"
    assert art.image_sha256 is None
    assert len(art.turns) == 3
    assert art.turns[0].side == "left"
    assert art.turns[1].side == "right"
    assert art.turns[2].side == "left"
    assert "0912345678" in art.phones
    assert any("fake-shop.example" in u.href for u in art.urls)
    assert any("123 Lê Thanh Nghị" in a for a in art.addresses)
    assert not any("99 Nguyễn Trãi" in a for a in art.addresses)
    assert captured["json"]["messages"][0]["content"][1]["type"] == "input_audio"
    assert captured["json"]["messages"][0]["content"][1]["input_audio"]["format"] == "wav"

    # End-to-end POST /cases/{sid}/evidence + assess_case
    st = SessionStore(cfg)
    st.connect()
    sid = st.create_session("Call shield test")["id"]
    st.close()

    def _open_store():
        s = SessionStore(cfg)
        s.connect()
        return s

    monkeypatch.setattr(im, "open_session_store", _open_store)
    monkeypatch.setattr(im.settings_store, "effective", lambda: cfg)

    client = TestClient(app)
    resp = client.post(
        f"/cases/{sid}/evidence",
        files={"file": ("cuoc_goi.mp3", b"ID3fake-mp3-data", "audio/mpeg")},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["kind"] == "audio"

    st2 = _open_store()
    try:
        atts = st2.get_attachments(sid)
        assert len(atts) == 1
        assert atts[0]["kind"] == "audio"
        assert atts[0]["sha256"] is not None

        # Run extractor (fallback rules will pick up verification refusal) + assess_case
        llm_payload = {
            "deal_type": "electronics",
            "product": {"value": "ThinkPad X1 Carbon", "source": body["artifact_id"], "quote": "ThinkPad X1 Carbon"},
            "asking_price": None,
            "deposit": {"value": "500k", "source": body["artifact_id"], "quote": "cọc trước 500k"},
            "deposit_reason": None,
            "payment_method": None,
            "bank_account_number": None,
            "bank_name": None,
            "account_holder": None,
            "seller_name": None,
            "seller_contacts": [],
            "seller_claims": [],
            "seller_requests": [],
            "seller_verification_response": None,
            "manipulation_cues": [],
            "channel_profile": None,
        }
        mock_client = MockLlmClient(cfg, [ChatResult(content=json.dumps(llm_payload, ensure_ascii=False))])
        saved = ex.extract_session(st2, sid, mock_client, "mock")
        assert saved["facts"].seller_verification_response is not None

        assessment = am.assess_case(st2, sid, cfg)
        assert any(f.id == "TXN_EVADES_VERIFICATION" for f in assessment.findings)
        assert assessment.transfer_gate is not None
        assert assessment.verification_kit is not None
        assert assessment.verification_kit.category_label == "Laptop / ThinkPad"
    finally:
        st2.close()


# --------------------------------------------------------------------------- #
# 3. TXN_EVADES_VERIFICATION & _verification_response_by_rule
# --------------------------------------------------------------------------- #
def test_txn_evades_verification_and_cooperative_and_rule_fallback():
    evasive = TransactionFacts(
        seller_verification_response=F("từ chối quay video", "Không tin thì thôi, khỏi mua, camera hỏng rồi"),
    )
    findings = detect_transaction(evasive)
    ev_f = next((f for f in findings if f.id == "TXN_EVADES_VERIFICATION"), None)
    assert ev_f is not None
    assert ev_f.severity == Severity.HIGH

    cooperative = TransactionFacts(
        seller_verification_response=F("đồng ý quay video liền", "Mình không từ chối, đồng ý quay video liền cho bạn xem"),
    )
    assert not any(f.id == "TXN_EVADES_VERIFICATION" for f in detect_transaction(cooperative))

    # Partial cooperation + explicit refusal must still fire
    mixed = TransactionFacts(
        seller_verification_response=F("đồng ý bán nhưng không quay", "Mình đồng ý giữ máy nhưng không quay video được đâu"),
    )
    assert any(f.id == "TXN_EVADES_VERIFICATION" for f in detect_transaction(mixed))

    # Deterministic fallback skips [right] buyer lines and captures [left] evasion
    evidence = {
        "e1": "[right] Anh đừng hỏi nhiều hay không quay video được ạ?\n[left] Hỏi làm gì nhiều, không tin thì thôi.",
    }
    fact = ex._verification_response_by_rule(evidence)
    assert fact is not None
    assert fact.source == "e1"
    assert "hỏi làm gì nhiều" in fact.quote.lower()


# --------------------------------------------------------------------------- #
# 4. build_verification_kit across categories & assess_case
# --------------------------------------------------------------------------- #
def test_build_verification_kit_categories_and_missing_angles(tmp_path):
    # ThinkPad / Laptop + product_vision missing_angles
    tp_facts = TransactionFacts(deal_type="electronics", product=F("ThinkPad X1 Carbon Gen 9"))
    kit_tp = build_verification_kit(
        tp_facts,
        missing=["seller_identity", "payment_method"],
        checks=[],
        product_visions=[{"status": "ok", "item_detected": "ThinkPad laptop", "missing_angles": ["mặt đáy serial", "màn hình BIOS", "bàn phím"]}],
    )
    assert kit_tp.category_label == "Laptop / ThinkPad"
    assert 2 <= len(kit_tp.messages) <= 3
    assert any("mặt đáy serial" in m.text for m in kit_tp.messages)
    assert any("BIOS" in item or "Computrace" in item for item in kit_tp.checklist)

    # iPhone
    ip_facts = TransactionFacts(deal_type="electronics", product=F("iPhone 15 Pro Max"))
    kit_ip = build_verification_kit(ip_facts, missing=[], checks=[Check(target="shop", kind="address", check="geocode", status="ok")], product_visions=[])
    assert kit_ip.category_label == "Điện thoại / iPhone"
    assert 2 <= len(kit_ip.messages) <= 3
    assert any("IMEI" in item or "iCloud" in item for item in kit_ip.checklist)

    # Camera
    cam_facts = TransactionFacts(deal_type="electronics", product=F("Máy ảnh Sony A7III"))
    kit_cam = build_verification_kit(cam_facts, missing=["payment_method"], checks=[], product_visions=[])
    assert kit_cam.category_label == "Máy ảnh / Ống kính"
    assert 2 <= len(kit_cam.messages) <= 3
    assert any("Shutter Count" in item for item in kit_cam.checklist)

    # Lodging
    lodg_facts = TransactionFacts(deal_type="lodging", product=F("Khách sạn SeaView Đà Nẵng"))
    kit_lodg = build_verification_kit(
        lodg_facts,
        missing=[],
        checks=[],
        product_visions=[{"status": "ok", "missing_angles": ["mặt sau"]}],
    )
    assert kit_lodg.category_label == "Đặt phòng khách sạn / Homestay"
    assert 2 <= len(kit_lodg.messages) <= 3
    assert not any(m.label == "Xin thêm góc ảnh còn thiếu" for m in kit_lodg.messages)
    assert any("tổng đài" in m.label.lower() or "lễ tân" in m.text.lower() for m in kit_lodg.messages)
    assert any("Google Maps" in item for item in kit_lodg.checklist)

    # assess_case returns verification_kit when attachments exist and None when empty
    cfg = _cfg(tmp_path)
    st = SessionStore(cfg)
    st.connect()
    try:
        empty_sid = st.create_session()["id"]
        assert am.assess_case(st, empty_sid, cfg).verification_kit is None

        sid = st.create_session()["id"]
        st.add_attachment(sid, "e1", "chat.txt", "text", text="Bán iPhone 15 Pro giá 18tr")
        pre_extract = am.assess_case(st, sid, cfg)
        assert pre_extract.verification_kit is not None
        assert pre_extract.verification_kit.category_label == "Giao dịch đồ cũ"
        assert 2 <= len(pre_extract.verification_kit.messages) <= 3

        st.add_facts(
            sid,
            ["e1"],
            TransactionFacts(deal_type="electronics", product=F("iPhone 15 Pro"), based_on=["e1"]).model_dump_json(),
            "m",
        )
        assessed = am.assess_case(st, sid, cfg)
        assert assessed.verification_kit is not None
        assert assessed.verification_kit.category_label == "Điện thoại / iPhone"
        assert 2 <= len(assessed.verification_kit.messages) <= 3
    finally:
        st.close()
