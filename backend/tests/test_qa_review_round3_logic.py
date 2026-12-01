"""Unit & integration tests for QA review round 3 fixes."""

from __future__ import annotations

import json
import os
import tempfile

import pytest

import extractor.main as ex
from core.config import load_config
from detectors.main import detect_transaction, has_unnegated_safe_payment, is_safe_payment_fact
from extractor.schema import Fact, TransactionFacts
from intake.vietqr import build_vietqr, parse_vietqr
from investigator import client as client_mod
from investigator.main import Assistant
from investigator.schema import ChatResult
from store.main import SessionStore


def F(value, quote=None, source="e1"):  # noqa: N802
    return Fact(value=value, source=source, quote=quote if quote is not None else value)


# --------------------------------------------------------------------------- #
# P1-01: Negation window ("dùng" vs "đừng", carrier/aux negations, deposit guard)
# --------------------------------------------------------------------------- #
def test_p1_01_dung_vs_dung_diacritic_and_aux_negations():
    assert has_unnegated_safe_payment("dùng COD") is True
    assert has_unnegated_safe_payment("đừng COD") is False
    assert has_unnegated_safe_payment("Đừng gặp trực tiếp") is False
    assert has_unnegated_safe_payment("không ship COD") is False
    assert has_unnegated_safe_payment("không thể gặp trực tiếp") is False
    assert has_unnegated_safe_payment("không chấp nhận COD") is False
    assert has_unnegated_safe_payment("không giao COD") is False


def test_p1_01_is_safe_payment_fact_quote_first():
    assert is_safe_payment_fact(None) is False
    assert is_safe_payment_fact(F("COD", "dùng COD")) is True
    assert is_safe_payment_fact(F("COD", "đừng COD")) is False
    assert is_safe_payment_fact(F("COD", "không ship COD")) is False
    assert is_safe_payment_fact(F("gặp trực tiếp", "không thể gặp trực tiếp")) is False
    assert is_safe_payment_fact(F("gặp trực tiếp", "xem máy")) is True


def test_p1_01_detect_transaction_negated_deposit_guard():
    # Negated deposit phrase in quote -> excluded from prepay
    neg_quote = TransactionFacts(deposit=F("500k", "Không cần đặt cọc 500k"))
    assert "TXN_DEPOSIT_BEFORE_INSPECTION" not in {f.id for f in detect_transaction(neg_quote)}

    # Negated deposit phrase in value when quote is bare amount -> excluded from prepay
    neg_val = TransactionFacts(deposit=F("không cần cọc", "500k"))
    assert "TXN_DEPOSIT_BEFORE_INSPECTION" not in {f.id for f in detect_transaction(neg_val)}

    # Positive plain quotes must still trigger prepay
    pos_plain = TransactionFacts(deposit=F("500k", "500k"))
    assert "TXN_DEPOSIT_BEFORE_INSPECTION" in {f.id for f in detect_transaction(pos_plain)}

    pos_coc = TransactionFacts(deposit=F("500k", "cọc 500k"))
    assert "TXN_DEPOSIT_BEFORE_INSPECTION" in {f.id for f in detect_transaction(pos_coc)}


# --------------------------------------------------------------------------- #
# P2-02: _deposit_from_requests negation check
# --------------------------------------------------------------------------- #
def test_p2_02_deposit_from_requests_ignores_negated_asks():
    assert ex._deposit_from_requests([F("đặt cọc", "Không cần đặt cọc 500k")]) is None
    assert ex._deposit_from_requests([F("không cần đặt cọc", "500k")]) is None
    promoted = ex._deposit_from_requests([F("đặt cọc", "Đặt cọc 500k")])
    assert promoted is not None and promoted.quote == "Đặt cọc 500k"


# --------------------------------------------------------------------------- #
# P2-03: Buyer-only transcript grounding & _price_by_rule
# --------------------------------------------------------------------------- #
def test_p2_03_buyer_only_transcript_never_falls_back_to_whole_text():
    evidence = {
        "e1": (
            "[right] Mình cọc trước 500k nha\n"
            "[buyer] Cho mình chuyển khoản trước 500k hoặc COD\n"
            "[right] Giá 5tr được không\n"
            "[buyer] Gửi video call kiểm tra giúp mình\n"
        )
    }
    reply = {
        "deposit": {"value": "500k", "source": "e1", "quote": "cọc trước 500k"},
        "payment_method": {"value": "COD", "source": "e1", "quote": "chuyển khoản trước 500k"},
        "seller_requests": [{"value": "cọc trước", "source": "e1", "quote": "cọc trước 500k"}],
        "seller_claims": [{"value": "COD", "source": "e1", "quote": "hoặc COD"}],
        "seller_verification_response": {"value": "video call", "source": "e1", "quote": "Gửi video call kiểm tra giúp mình"},
    }
    mock = client_mod.MockLlmClient(load_config(), [ChatResult(content=json.dumps(reply, ensure_ascii=False))])
    facts = ex.extract(evidence, mock)

    assert facts.deposit is None
    assert facts.payment_method is None
    assert facts.seller_requests == []
    assert facts.seller_claims == []
    assert facts.seller_verification_response is None
    assert facts.asking_price is None  # _price_by_rule must also drop [right]/[buyer] lines
    for field in ("deposit", "payment_method", "seller_requests", "seller_claims", "seller_verification_response"):
        assert field in facts.ungrounded

    # Untagged listing text still grounds normally
    untagged = {"e1": "Bán MacBook giá 10tr. Cọc trước 500k."}
    reply_untagged = {"deposit": {"value": "500k", "source": "e1", "quote": "Cọc trước 500k"}}
    mock2 = client_mod.MockLlmClient(load_config(), [ChatResult(content=json.dumps(reply_untagged, ensure_ascii=False))])
    facts2 = ex.extract(untagged, mock2)
    assert facts2.deposit is not None and facts2.deposit_vnd == 500_000


def test_p2_03_price_by_rule_drops_buyer_tags():
    assert ex._price_by_rule({"e1": "[buyer] Giá: 5tr\n[right] Giá 6tr"}) is None
    found = ex._price_by_rule({"e1": "[buyer] Giá: 5tr\n[left] Giá: 9tr5"})
    assert found is not None and ex.parse_vnd(found.quote) == 9_500_000


# --------------------------------------------------------------------------- #
# P2-04: parse_vnd explicit priority & plain fallback filtering
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("text,expected", [
    ("Laptop 2024 giá 8tr", 8_000_000),
    ("STK 12345678, cọc 500k", 500_000),
    ("STK 123456", None),
    ("tài khoản: 1234567", None),
    ("2024", None),
    ("Laptop đời 2023", None),
    ("15.000.000", 15_000_000),
])
def test_p2_04_parse_vnd_explicit_over_plain_and_id_year_skip(text, expected):
    assert ex.parse_vnd(text) == expected


# --------------------------------------------------------------------------- #
# P2-10: VietQR UTF-8 CRC & strict terminal 6304 check
# --------------------------------------------------------------------------- #
def test_p2_10_vietqr_unicode_crc_and_trailing_data_rejected():
    payload = build_vietqr("970436", "0123456789", amount_vnd=500_000, purpose="Cọc máy")
    parsed = parse_vietqr(payload)
    assert parsed is not None
    assert parsed["purpose"] == "Cọc máy"
    assert parsed["crc_valid"] is True

    # Appending an unchecked TLV tag after 6304XXXX must fail CRC validation
    with_trailing = payload + "9904abcd"
    parsed_trailing = parse_vietqr(with_trailing)
    assert parsed_trailing is not None
    assert parsed_trailing["crc_valid"] is False


# --------------------------------------------------------------------------- #
# P2-17: SSE / Ollama stream truncation & error propagation
# --------------------------------------------------------------------------- #
class _FakeStreamResp:
    def __init__(self, lines):
        self._lines = lines

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def raise_for_status(self):
        pass

    def iter_lines(self):
        return iter(self._lines)


def test_p2_17_openai_stream_truncated_and_error_with_choices(monkeypatch):
    # 1. Truncated stream without [DONE] or finish_reason
    trunc_lines = [b'data: {"choices": [{"delta": {"content": "Mot nua"}}]}']
    monkeypatch.setattr(client_mod, "http_post", lambda *a, **k: _FakeStreamResp(trunc_lines))
    cfg = load_config()
    cfg.assistant.backend = "openrouter"
    out = list(client_mod.LlmClient(cfg)._openai_stream([{"role": "user", "content": "hi"}], None))
    assert out[0] == ("token", "Mot nua")
    assert out[-1][0] == "done" and out[-1][1].error

    # 2. SSE error alongside non-empty choices must still propagate as error
    err_lines = [
        b'data: {"choices": [{"delta": {"content": "partial"}}], "error": {"message": "Upstream error"}}',
    ]
    monkeypatch.setattr(client_mod, "http_post", lambda *a, **k: _FakeStreamResp(err_lines))
    out2 = list(client_mod.LlmClient(cfg)._openai_stream([{"role": "user", "content": "hi"}], None))
    assert out2[-1] == ("done", ChatResult(error="Upstream error"))


def test_p2_17_ollama_stream_truncated_and_error_and_not_persisted(monkeypatch):
    trunc_lines = [
        json.dumps({"message": {"content": "Dang tra loi "}, "done": False}).encode(),
    ]
    monkeypatch.setattr(client_mod, "http_post", lambda *a, **k: _FakeStreamResp(trunc_lines))
    cfg = load_config()
    cfg.assistant.backend = "ollama"
    out = list(client_mod.LlmClient(cfg)._ollama_stream([{"role": "user", "content": "hi"}], None))
    assert out == [
        ("token", "Dang tra loi "),
        ("error", "Kết nối tới Ollama bị ngắt giữa chừng trước khi trả lời xong."),
    ]

    err_lines = [json.dumps({"error": "model crashed"}).encode()]
    monkeypatch.setattr(client_mod, "http_post", lambda *a, **k: _FakeStreamResp(err_lines))
    out_err = list(client_mod.LlmClient(cfg)._ollama_stream([{"role": "user", "content": "hi"}], None))
    assert out_err == [("error", "model crashed")]

    # Verify _stream_answer does NOT persist partial text when stream truncates/errors
    with tempfile.TemporaryDirectory() as d:
        cfg.assistant.db_path = os.path.join(d, "s.sqlite")
        cfg.assistant.settings_path = os.path.join(d, "settings.json")
        cfg.assistant.allowed_tools = []
        monkeypatch.setattr(client_mod, "http_post", lambda *a, **k: _FakeStreamResp(trunc_lines))
        store = SessionStore(cfg)
        store.connect()
        try:
            sid = store.create_session()["id"]
            events = list(Assistant(cfg, store).run(sid, "xin chào"))
            types = [e["type"] for e in events]
            assert "error" in types
            assert "done" not in types
            assert [m["role"] for m in store.get_messages(sid)] == ["user"]
        finally:
            store.close()


def test_p1_08_offline_non_loopback_ollama_blocked(monkeypatch):
    called = []
    monkeypatch.setattr(client_mod, "http_post", lambda *a, **k: called.append(1))
    cfg = load_config()
    cfg.assistant.backend = "ollama"
    cfg.assistant.base_url = "http://192.168.1.50:11434"
    cfg.assistant.allow_network = False

    cli = client_mod.LlmClient(cfg)
    assert cli.available() is False
    res = cli.chat([{"role": "user", "content": "hi"}])
    assert res.error and called == []
    stream_out = list(cli.stream([{"role": "user", "content": "hi"}]))
    assert len(stream_out) == 1 and stream_out[0][0] == "error" and called == []

    # Loopback Ollama stays available offline
    cfg.assistant.base_url = "http://127.0.0.1:11434"
    assert client_mod.LlmClient(cfg).available() is True

