"""Unit tests for QA review round 2 fixes."""

from __future__ import annotations

import asyncio
import json

import pytest
from fastapi.testclient import TestClient

import extractor.main as ex
from api.main import app
from core import settings_store as S
from core.config import load_config
from detectors.main import detect_transaction, has_unnegated_safe_payment
from detectors.schema import Severity
from extractor.schema import Fact, TransactionFacts
from intake.vietqr import crc16_ccitt, parse_vietqr
from investigator import client as client_mod
from investigator import main as inv_main
from investigator.schema import ChatResult
from store.main import SessionStore


def F(value, quote=None, source="e1"):  # noqa: N802
    return Fact(value=value, source=source, quote=quote or value)


# --------------------------------------------------------------------------- #
# 1. Negation-aware COD / prepay & VietQR tolerance
# --------------------------------------------------------------------------- #
def test_has_unnegated_safe_payment_handles_negation():
    assert has_unnegated_safe_payment("không nhận COD, chỉ nhận chuyển khoản") is False
    assert has_unnegated_safe_payment("Không COD, chuyển khoản trước 100%") is False
    assert has_unnegated_safe_payment("miễn gặp trực tiếp, chỉ ship") is False
    assert has_unnegated_safe_payment("Ship COD, không cần chuyển khoản trước") is True
    assert has_unnegated_safe_payment("Không nhận COD, nhưng có thể gặp trực tiếp xem máy") is True


def test_detect_transaction_negated_cod_and_negated_prepay():
    # "Không COD, chuyển khoản trước 100%" -> prepay unnegated, safe empty -> HIGH
    facts_no_cod = TransactionFacts(
        payment_method=F("chuyển khoản trước", "Không COD, chuyển khoản trước 100%"),
        seller_requests=[F("không nhận COD", "không nhận COD, chỉ nhận chuyển khoản")],
    )
    by_id = {f.id: f for f in detect_transaction(facts_no_cod)}
    assert by_id["TXN_DEPOSIT_BEFORE_INSPECTION"].severity == Severity.HIGH

    # "Ship COD, không cần chuyển khoản trước" -> safe unnegated, prepay empty -> NO deposit warning
    facts_cod_no_prepay = TransactionFacts(
        payment_method=F("Ship COD", "Ship COD, không cần chuyển khoản trước"),
        seller_requests=[F("không cần chuyển khoản trước", "Ship COD, không cần chuyển khoản trước")],
    )
    ids = {f.id for f in detect_transaction(facts_cod_no_prepay)}
    assert "TXN_DEPOSIT_BEFORE_INSPECTION" not in ids

    # Negated COD in quote even if Fact.value is shorthand "COD" must NOT soften to MEDIUM
    facts_neg_cod_val = TransactionFacts(
        deposit=F("500k", "cọc 500k"),
        deposit_vnd=500_000,
        payment_method=F("COD", "không nhận COD"),
    )
    by_id_neg = {f.id: f for f in detect_transaction(facts_neg_cod_val)}
    assert by_id_neg["TXN_DEPOSIT_BEFORE_INSPECTION"].severity == Severity.HIGH


def test_detect_transaction_vietqr_amount_tolerance():
    facts_5m = TransactionFacts(asking_price=F("5tr"), asking_price_vnd=5_000_000, based_on=["e1"])
    qr_5_03m = {"bank_name": "Vietcombank", "account_number": "0123456789", "amount_vnd": 5_030_000, "_source": "e2"}
    assert not any(f.id == "TXN_VIETQR_AMOUNT_MISMATCH" for f in detect_transaction(facts_5m, vietqrs=[qr_5_03m]))

    qr_5_2m = {"bank_name": "Vietcombank", "account_number": "0123456789", "amount_vnd": 5_200_000, "_source": "e2"}
    hits_5_2m = [f for f in detect_transaction(facts_5m, vietqrs=[qr_5_2m]) if f.id == "TXN_VIETQR_AMOUNT_MISMATCH"]
    assert len(hits_5_2m) == 1 and hits_5_2m[0].severity == Severity.HIGH

    facts_500k = TransactionFacts(deposit=F("500k"), deposit_vnd=500_000, based_on=["e1"])
    qr_12m = {"bank_name": "Vietcombank", "account_number": "0123456789", "amount_vnd": 12_000_000, "_source": "e2"}
    hits_12m = [f for f in detect_transaction(facts_500k, vietqrs=[qr_12m]) if f.id == "TXN_VIETQR_AMOUNT_MISMATCH"]
    assert len(hits_12m) == 1 and hits_12m[0].severity == Severity.HIGH


# --------------------------------------------------------------------------- #
# 2. parse_vnd accuracy & seller-only grounding
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("text,expected", [
    ("15 củ", 15_000_000),
    ("15 cũ", None),
    ("iPhone 12 cũ giá 8tr", 8_000_000),
    ("1.500k", 1_500_000),
    ("1,500k", 1_500_000),
    ("1,5k", 1_500),
    ("cọc 500k giữ máy 9tr5", 500_000),
    ("STK 0123456789", None),
    ("STK 19033445566", None),
    ("STK 0123456789 cọc 500k", 500_000),
    ("150.000.000đ", 150_000_000),
])
def test_parse_vnd_edge_cases(text, expected):
    assert ex.parse_vnd(text) == expected


def test_seller_only_grounding_drops_buyer_right_quotes():
    evidence = {
        "e1": (
            "[left] Giá 10tr bạn nhé\n"
            "[seller] Máy zin chưa sửa chữa\n"
            "[right] Mình chỉ chuyển khoản trước 500k hoặc COD được không?\n"
            "[right] Gửi video call kiểm tra giúp mình nhé\n"
        )
    }
    reply = {
        "asking_price": {"value": "10tr", "source": "e1", "quote": "Giá 10tr"},
        "deposit": {"value": "500k", "source": "e1", "quote": "chuyển khoản trước 500k"},
        "payment_method": {"value": "COD", "source": "e1", "quote": "COD được không"},
        "seller_claims": [
            {"value": "máy zin", "source": "e1", "quote": "Máy zin chưa sửa chữa"},
            {"value": "chuyển trước", "source": "e1", "quote": "[right] Mình chỉ chuyển khoản trước 500k"},
        ],
        "seller_requests": [
            {"value": "chuyển khoản trước", "source": "e1", "quote": "chuyển khoản trước 500k"},
        ],
        "seller_verification_response": {
            "value": "video call", "source": "e1", "quote": "Gửi video call kiểm tra giúp mình nhé",
        },
    }
    client = ex.make_client(load_config())  # unused; mock below
    from investigator.client import MockLlmClient
    mock = MockLlmClient(load_config(), [ChatResult(content=json.dumps(reply, ensure_ascii=False))])
    facts = ex.extract(evidence, mock)

    assert facts.asking_price is not None and facts.asking_price_vnd == 10_000_000
    assert facts.deposit is None
    assert facts.payment_method is None
    assert [c.value for c in facts.seller_claims] == ["máy zin"]
    assert facts.seller_requests == []
    assert facts.seller_verification_response is None
    for field in ("deposit", "payment_method", "seller_claims", "seller_requests", "seller_verification_response"):
        assert field in facts.ungrounded


# --------------------------------------------------------------------------- #
# 3. VietQR amount safety & CRC fix
# --------------------------------------------------------------------------- #
def _tlv(tag: str, val: str) -> str:
    return f"{tag}{len(val):02d}{val}"


def _make_vietqr(amount_str: str | None = None, purpose: str | None = None, pad_for_6304: bool = False) -> str:
    acct = _tlv("00", "970436") + _tlv("01", "0123456789")
    tag38 = _tlv("00", "A000000727") + _tlv("01", acct) + _tlv("02", "QRIBFTTA")
    parts = [_tlv("00", "01"), _tlv("01", "12" if amount_str else "11"), _tlv("38", tag38), _tlv("53", "704")]
    if amount_str is not None:
        parts.append(_tlv("54", amount_str))
    parts.append(_tlv("58", "VN"))
    if purpose is not None:
        parts.append(_tlv("62", _tlv("08", purpose)))
    if pad_for_6304:
        cand = "".join(parts) + _tlv("59", "S047824") + "6304"
        assert crc16_ccitt(cand.encode("utf-8")) == "6304"
        return cand + "6304"
    body = "".join(parts) + "6304"
    return body + crc16_ccitt(body.encode("utf-8"))


@pytest.mark.parametrize("bad_amt", ["nan", "inf", "-inf", "1e500", "0", "-500", "abc"])
def test_vietqr_non_finite_or_invalid_amount_does_not_crash(bad_amt):
    raw = _make_vietqr(amount_str=bad_amt)
    parsed = parse_vietqr(raw)
    assert parsed is not None
    assert parsed["amount_vnd"] is None


def test_vietqr_crc_6304_collision_and_utf8_tag62():
    payload_6304 = _make_vietqr(pad_for_6304=True)
    assert payload_6304.endswith("63046304")
    parsed_6304 = parse_vietqr(payload_6304)
    assert parsed_6304 is not None
    assert parsed_6304["crc_valid"] is True

    payload_utf8 = _make_vietqr(amount_str="500000", purpose="Cọc iPhone")
    parsed_utf8 = parse_vietqr(payload_utf8)
    assert parsed_utf8 is not None
    assert parsed_utf8["purpose"] == "Cọc iPhone"
    assert parsed_utf8["amount_vnd"] == 500_000
    assert parsed_utf8["crc_valid"] is True


# --------------------------------------------------------------------------- #
# 4. SSE stream error propagation & guaranteed DB close
# --------------------------------------------------------------------------- #
def test_openai_stream_propagates_sse_error_and_skips_empty_chunks(monkeypatch):
    lines = [
        b"data: {}",
        b'data: {"choices": []}',
        b'data: {"error": {"message": "Rate limit exceeded", "code": 429}}',
    ]

    class Resp:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def raise_for_status(self):
            pass

        def iter_lines(self):
            return iter(lines)

    monkeypatch.setattr(client_mod, "http_post", lambda *a, **k: Resp())
    cfg = load_config()
    cfg.assistant.backend = "openrouter"
    out = list(client_mod.LlmClient(cfg)._openai_stream([{"role": "user", "content": "hi"}], None))
    assert out == [("done", ChatResult(error="Rate limit exceeded"))]


def test_assistant_chat_closes_store_on_prep_error_and_early_generator_exit(tmp_path, monkeypatch):
    cfg = load_config()
    cfg.assistant.db_path = str(tmp_path / "sse.sqlite")
    cfg.assistant.settings_path = str(tmp_path / "sse_settings.json")
    cfg.assistant.enable_assistant = True
    cfg.assistant.backend = "mock"

    orig = (S.CONFIG.assistant.db_path, S.CONFIG.assistant.settings_path, S.CONFIG.assistant.enable_assistant, S.CONFIG.assistant.backend)
    S.CONFIG.assistant.db_path = cfg.assistant.db_path
    S.CONFIG.assistant.settings_path = cfg.assistant.settings_path
    S.CONFIG.assistant.enable_assistant = True
    S.CONFIG.assistant.backend = "mock"
    S.reload()

    try:
        # Create a real session
        c = TestClient(app)
        sid = c.post("/assistant/sessions").json()["id"]

        closed_stores: list[bool] = []

        def tracked_open():
            st = SessionStore(S.effective())
            st.connect()
            orig_close = st.close

            def wrapped_close():
                closed_stores.append(True)
                orig_close()

            st.close = wrapped_close
            return st

        monkeypatch.setattr(inv_main, "open_session_store", tracked_open)

        # 1) Prep exception in _vision_attachments closes store
        def boom_vision(*a, **k):
            raise RuntimeError("vision prep failed")

        monkeypatch.setattr(inv_main, "_vision_attachments", boom_vision)

        class DummyReq:
            def __init__(self, payload):
                self._payload = payload

            async def json(self):
                return self._payload

        with pytest.raises(RuntimeError, match="vision prep failed"):
            asyncio.run(inv_main.assistant_chat(DummyReq({"session_id": sid, "message": "hi"})))
        assert len(closed_stores) == 1

        # 2) Early GeneratorExit closes store cleanly with no RuntimeError
        monkeypatch.setattr(inv_main, "_vision_attachments", lambda *a, **k: [])
        monkeypatch.setattr(
            inv_main.Assistant,
            "run",
            lambda self, s, m, atts: iter([
                {"type": "token", "text": "a"},
                {"type": "token", "text": "b"},
                {"type": "done", "content": "ab"},
            ]),
        )
        resp = asyncio.run(inv_main.assistant_chat(DummyReq({"session_id": sid, "message": "hi"})))
        gen = resp.body_iterator
        first = asyncio.run(gen.__anext__()) if hasattr(gen, "__anext__") else next(gen)
        assert "token" in (first.decode() if isinstance(first, bytes) else first)
        if hasattr(gen, "aclose"):
            asyncio.run(gen.aclose())
        else:
            gen.close()
        assert len(closed_stores) == 2
    finally:
        (
            S.CONFIG.assistant.db_path,
            S.CONFIG.assistant.settings_path,
            S.CONFIG.assistant.enable_assistant,
            S.CONFIG.assistant.backend,
        ) = orig
        S.reload()
