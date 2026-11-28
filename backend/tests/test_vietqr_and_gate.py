"""Tests for offline VietQR EMVCo decoder, transaction rules, pre-transfer gate, and emergency dossier."""

from __future__ import annotations

from fastapi.testclient import TestClient
import pytest

import assessor.main as am
from api.main import app
from assessor.schema import CaseVerdict
from core.config import Config, load_config
from detectors.main import detect_transaction
from detectors.schema import Severity
from extractor.schema import Fact, TransactionFacts
from intake import main as intake_main
from intake.schema import EmailArtifact, SourceType
from intake.vietqr import (
    VN_BANK_BINS,
    build_vietqr,
    crc16_ccitt,
    format_vietqr_line,
    format_vnd,
    parse_tlv,
    parse_vietqr,
)
from store.main import SessionStore


def F(value, quote=None, source="e1"):  # noqa: N802
    return Fact(value=value, source=source, quote=quote or value)


# --------------------------------------------------------------------------- #
# 1. Pure VietQR / TLV / MoMo QR parsing
# --------------------------------------------------------------------------- #
def test_format_vnd_and_bin_map():
    assert format_vnd(5_000_000) == "5.000.000 đ"
    assert len(VN_BANK_BINS) >= 45
    assert VN_BANK_BINS["970436"] == "Vietcombank"
    assert VN_BANK_BINS["971025"] == "MoMo"


def test_build_and_parse_static_vietqr():
    payload = build_vietqr("970436", "0123456789")
    parsed = parse_vietqr(payload)
    assert parsed is not None
    assert parsed["standard"] == "vietqr"
    assert parsed["bank_bin"] == "970436"
    assert parsed["bank_name"] == "Vietcombank"
    assert parsed["account_number"] == "0123456789"
    assert parsed["amount_vnd"] is None
    assert parsed["dynamic"] is False
    assert parsed["currency"] == "VND"
    assert parsed["crc_valid"] is True


def test_build_and_parse_dynamic_vietqr_with_purpose_and_receiver():
    payload = build_vietqr(
        "970422",
        "9988776655",
        amount_vnd=2_500_000,
        purpose="Coc iPhone 14",
        receiver_name="NGUYEN VAN B",
    )
    parsed = parse_vietqr(payload)
    assert parsed is not None
    assert parsed["bank_name"] == "MB Bank"
    assert parsed["account_number"] == "9988776655"
    assert parsed["amount_vnd"] == 2_500_000
    assert parsed["purpose"] == "Coc iPhone 14"
    assert parsed["receiver_name"] == "NGUYEN VAN B"
    assert parsed["dynamic"] is True
    assert parsed["crc_valid"] is True


def test_parse_vietqr_detects_invalid_crc():
    payload = build_vietqr("970407", "19033445566", amount_vnd=500_000)
    corrupted = payload[:-4] + ("0000" if payload[-4:] != "0000" else "FFFF")
    parsed = parse_vietqr(corrupted)
    assert parsed is not None
    assert parsed["crc_valid"] is False
    assert crc16_ccitt(b"123456789") == "29B1"


def test_parse_legacy_momo_personal_qr():
    raw = "2|99|0912345678|NGUYEN VAN A||0|0|500000"
    parsed = parse_vietqr(raw)
    assert parsed == {
        "standard": "momo_qr",
        "bank_bin": "971025",
        "bank_name": "MoMo",
        "account_number": "0912345678",
        "receiver_name": "NGUYEN VAN A",
        "amount_vnd": 500_000,
        "currency": "VND",
        "purpose": None,
        "dynamic": True,
        "crc_valid": None,
    }
    static_momo = parse_vietqr("2|99|0912345678|NGUYEN VAN A||0|0|0")
    assert static_momo is not None
    assert static_momo["amount_vnd"] is None
    assert static_momo["dynamic"] is False


def test_parse_vietqr_and_tlv_reject_urls_and_malformed_strings():
    assert parse_vietqr("") is None
    assert parse_vietqr("https://vietqr.net/pay/123") is None
    assert parse_vietqr("hello world") is None
    assert parse_tlv("00AB12") == {}
    assert parse_tlv("0010short") == {}
    assert parse_tlv("00") == {}


# --------------------------------------------------------------------------- #
# 2. Intake merge + offline QR-only ingest_image + evidence_text
# --------------------------------------------------------------------------- #
def test_merge_vietqr_and_evidence_text():
    art = intake_main.ingest_text("Chuyển cọc qua mã QR bên dưới", SourceType.CHAT)
    qr = build_vietqr("970418", "1234567890", amount_vnd=1_000_000, purpose="Coc may")
    rem = intake_main._merge_vietqr(art, [qr, qr, "https://example.com/pay"])
    assert rem == ["https://example.com/pay"]
    assert len(art.vietqr) == 1
    assert art.vietqr[0]["bank_name"] == "BIDV"
    assert art.urls == []
    intake_main._merge_qr_urls(art, rem)
    assert [u.href for u in art.urls] == ["https://example.com/pay"]

    txt = intake_main.evidence_text(art)
    assert "[vietqr]" in txt
    assert "BIDV" in txt
    assert "1.000.000 đ" in txt


def test_ingest_image_offline_qr_only_succeeds(monkeypatch):
    cfg = load_config()
    cfg.assistant.allow_cloud_ocr = False
    qr = build_vietqr("970436", "0011223344", amount_vnd=2_000_000)
    monkeypatch.setattr(intake_main, "_decode_qr", lambda data, c: [qr])

    art = intake_main.ingest_image(b"\x89PNG\r\n\x1a\n fake", SourceType.CHAT, cfg)
    assert art.ocr_engine == "qr_only"
    assert len(art.vietqr) == 1
    assert art.vietqr[0]["account_number"] == "0011223344"
    assert art.urls == []


def test_ingest_image_offline_without_qr_still_raises(monkeypatch):
    cfg = load_config()
    cfg.assistant.allow_cloud_ocr = False
    monkeypatch.setattr(intake_main, "_decode_qr", lambda data, c: [])
    with pytest.raises(RuntimeError):
        intake_main.ingest_image(b"\x89PNG\r\n\x1a\n fake", SourceType.CHAT, cfg)


# --------------------------------------------------------------------------- #
# 3. Detector rules: TXN_VIETQR_AMOUNT_MISMATCH & TXN_VIETQR_ACCOUNT_MISMATCH
# --------------------------------------------------------------------------- #
def test_detect_transaction_vietqr_amount_mismatch():
    facts = TransactionFacts(
        deposit=F("500k", "cọc 500k"),
        deposit_vnd=500_000,
        bank_account_number=F("0123456789"),
        based_on=["e1"],
    )
    qr_higher = {
        "bank_name": "Vietcombank",
        "account_number": "0123456789",
        "amount_vnd": 5_000_000,
        "_source": "e2",
        "_quote": "[vietqr] Ngân hàng: Vietcombank | STK: 0123456789 | Số tiền QR: 5.000.000 đ",
    }
    findings = detect_transaction(facts, vietqrs=[qr_higher])
    amt = [f for f in findings if f.id == "TXN_VIETQR_AMOUNT_MISMATCH"]
    assert len(amt) == 1 and amt[0].severity == Severity.HIGH

    qr_equal = dict(qr_higher, amount_vnd=500_000)
    findings_eq = detect_transaction(facts, vietqrs=[qr_equal])
    assert not any(f.id == "TXN_VIETQR_AMOUNT_MISMATCH" for f in findings_eq)


def test_detect_transaction_vietqr_account_mismatch():
    facts = TransactionFacts(
        bank_account_number=F("0123-456-789"),
        based_on=["e1"],
    )
    qr_diff = {"bank_name": "MB Bank", "account_number": "9999888877", "_source": "e2"}
    findings = detect_transaction(facts, vietqrs=[qr_diff])
    acct = [f for f in findings if f.id == "TXN_VIETQR_ACCOUNT_MISMATCH"]
    assert len(acct) == 1 and acct[0].severity == Severity.MEDIUM

    qr_same = {"bank_name": "MB Bank", "account_number": "0123456789", "_source": "e2"}
    assert not any(f.id == "TXN_VIETQR_ACCOUNT_MISMATCH" for f in detect_transaction(facts, vietqrs=[qr_same]))


# --------------------------------------------------------------------------- #
# 4. CaseAssessment.transfer_gate + vietqr checks + emergency dossier report
# --------------------------------------------------------------------------- #
def _setup_case(tmp_path, facts=None, qr_payloads=None, texts=("Bán iPhone",)):
    cfg = Config()
    cfg.assistant.db_path = str(tmp_path / "s.sqlite")
    st = SessionStore(cfg)
    st.connect()
    sid = st.create_session()["id"]
    for i, t in enumerate(texts, 1):
        eid = f"e{i}"
        art = EmailArtifact(
            artifact_id=eid,
            source_format="image" if qr_payloads and i == 1 else "text",
            source_type=SourceType.CHAT,
            body_text=t,
            vietqr=qr_payloads if (qr_payloads and i == 1) else [],
        )
        st.add_attachment(
            sid, eid, f"f{i}.txt", art.source_format,
            text=intake_main.evidence_text(art),
            artifact_json=art.model_dump_json(),
        )
    if facts is not None:
        st.add_facts(sid, facts.based_on, facts.model_dump_json(), "m")
    return cfg, st, sid


def test_transfer_gate_actions_and_vietqr_checks(tmp_path):
    # 1. None when no payment/deposit/STK/VietQR signal
    facts_none = TransactionFacts(
        product=F("MacBook"),
        asking_price=F("10tr"),
        asking_price_vnd=10_000_000,
        payment_method=F("gặp trực tiếp", "gặp trực tiếp xem máy rồi trả tiền"),
        seller_name=F("An"),
        based_on=["e1"],
    )
    cfg, st, sid = _setup_case(tmp_path / "none", facts=facts_none)
    a_none = am.assess_case(st, sid, cfg)
    assert a_none.verdict == CaseVerdict.LOW_RISK
    assert a_none.transfer_gate is None
    st.close()

    # 2. verify_and_cap when LOW_RISK with matching STK/VietQR
    qr_ok = parse_vietqr(build_vietqr("970436", "0123456789", receiver_name="NGUYEN VAN AN"))
    facts_low = TransactionFacts(
        product=F("MacBook"),
        asking_price=F("10tr"),
        asking_price_vnd=10_000_000,
        payment_method=F("gặp trực tiếp", "gặp trực tiếp xem máy rồi trả tiền"),
        bank_account_number=F("0123456789"),
        account_holder=F("NGUYEN VAN AN"),
        seller_name=F("An"),
        based_on=["e1"],
    )
    cfg, st, sid = _setup_case(tmp_path / "low", facts=facts_low, qr_payloads=[qr_ok])
    a_low = am.assess_case(st, sid, cfg)
    assert a_low.verdict == CaseVerdict.LOW_RISK
    assert a_low.transfer_gate is not None
    assert a_low.transfer_gate.action == "verify_and_cap"
    assert any(c.kind == "vietqr" and c.check == "vietqr" and c.status == "ok" for c in a_low.checks)
    st.close()

    # 3. caution when VERIFICATION_REQUIRED with VietQR
    cfg, st, sid = _setup_case(tmp_path / "caution", facts=None, qr_payloads=[qr_ok])
    a_caution = am.assess_case(st, sid, cfg)
    assert a_caution.verdict == CaseVerdict.VERIFICATION_REQUIRED
    assert a_caution.transfer_gate is not None
    assert a_caution.transfer_gate.action == "caution"
    st.close()

    # 4. stop when TXN_VIETQR_AMOUNT_MISMATCH
    qr_bad = parse_vietqr(build_vietqr("970422", "99887766", amount_vnd=5_000_000))
    facts_bad = TransactionFacts(
        product=F("iPhone 14"),
        asking_price=F("10tr"),
        asking_price_vnd=10_000_000,
        deposit=F("500k", "cọc 500k"),
        deposit_vnd=500_000,
        payment_method=F("chuyển khoản trước"),
        bank_account_number=F("99887766"),
        seller_name=F("Linh"),
        based_on=["e1"],
    )
    cfg, st, sid = _setup_case(tmp_path / "stop", facts=facts_bad, qr_payloads=[qr_bad])
    a_stop = am.assess_case(st, sid, cfg)
    assert a_stop.transfer_gate is not None
    assert a_stop.transfer_gate.action == "stop"
    assert a_stop.transfer_gate.qr_amount_vnd == 5_000_000
    assert any(c.kind == "vietqr" and c.status == "hit" for c in a_stop.checks)
    st.close()


def test_report_includes_dossier_15min_and_escapes_xss(tmp_path, monkeypatch):
    xss_qr = {
        "standard": "vietqr",
        "bank_bin": "970436",
        "bank_name": "<script>alert('bank')</script>",
        "account_number": "0123456789<script>1</script>",
        "receiver_name": "<b>BAD</b>",
        "amount_vnd": 3_000_000,
        "currency": "VND",
        "purpose": "Coc<script>x</script>",
        "dynamic": True,
        "crc_valid": True,
    }
    facts = TransactionFacts(
        product=F("iPhone"),
        asking_price=F("10tr"),
        asking_price_vnd=10_000_000,
        deposit=F("500k", "cọc 500k"),
        deposit_vnd=500_000,
        seller_name=F("Seller <script>xss</script>"),
        seller_contacts=[F("0912345678")],
        based_on=["e1"],
    )
    cfg, st, sid = _setup_case(tmp_path, facts=facts, qr_payloads=[xss_qr])
    st.close()

    def _store():
        s = SessionStore(cfg)
        s.connect()
        return s

    monkeypatch.setattr(am, "open_session_store", _store)
    resp = TestClient(app).get(f"/assess/{sid}/report")
    assert resp.status_code == 200
    csp = resp.headers["content-security-policy"]
    assert "default-src 'none'" in csp and "script-src" not in csp
    html = resp.text
    assert "Hồ sơ định danh giao dịch" in html
    assert "15 phút" in html
    assert "1900 5454 41" in html
    assert "canhbao.ncsc.gov.vn" in html
    assert "3.000.000 đ" in html
    assert "<script>" not in html
    assert "&lt;script&gt;alert(&#x27;bank&#x27;)&lt;/script&gt;" in html


def test_datalab_tokens_reads_temp_file_without_handle_lock(monkeypatch):
    import sys
    from pathlib import Path
    from types import SimpleNamespace as NS

    seen = []

    class Client:
        def __init__(self, api_key):
            pass

        def convert(self, file_path, options):
            seen.append(Path(file_path).read_bytes())
            return NS(json={"children": [{"bbox": [0, 0, 10, 10], "children": [
                {"html": "<p>ok</p>", "bbox": [1, 1, 5, 5]}]}]})

    monkeypatch.setitem(sys.modules, "datalab_sdk", NS(DatalabClient=Client, ConvertOptions=lambda **kw: kw))
    toks = intake_main._datalab_tokens(b"png-bytes", (10, 10))
    assert seen == [b"png-bytes"]
    assert [t.text for t in toks] == ["ok"]


def test_deposit_promoted_from_seller_requests_when_llm_leaves_deposit_null():
    import json
    import extractor.main as ex
    from core.config import Config
    from investigator.client import MockLlmClient
    from investigator.schema import ChatResult

    deposit_payload = json.dumps({
        "asking_price": {"value": "10tr", "source": "e2", "quote": "Bán ThinkPad X1 Carbon 10tr"},
        "deposit": None,
        "seller_requests": [{"value": "cọc trước 500k", "source": "e2", "quote": "cọc trước 500k giữ máy nhé"}],
    })
    financing_payload = json.dumps({
        "deposit": None,
        "seller_requests": [{"value": "đưa trước 4tr", "source": "e3", "quote": "hồ sơ xấu đưa trước 4tr bao duyệt"}],
    })
    client = MockLlmClient(Config(), script=[ChatResult(content=deposit_payload), ChatResult(content=financing_payload)])

    facts = ex.extract({"e2": "Bán ThinkPad X1 Carbon 10tr, cọc trước 500k giữ máy nhé"}, client)
    assert facts.deposit is not None
    assert facts.deposit.quote == "cọc trước 500k giữ máy nhé"
    assert facts.deposit_vnd == 500_000

    financing = ex.extract({"e3": "góp hồ sơ xấu đưa trước 4tr bao duyệt"}, client)
    assert financing.deposit is None
    assert financing.deposit_vnd is None

