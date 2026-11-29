"""Tests for Issue #5 (Core #4): contextual deposit softening, lodging fraud rules,
seller-only manipulation cue grounding, and overlap deduplication."""

from __future__ import annotations

import json

import pytest

import assessor.main as am
import extractor.main as ex
from assessor.schema import AnalysisResult, CaseVerdict, Check
from core.config import Config
from detectors.main import detect_transaction
from detectors.schema import Category, Finding, Severity
from extractor.schema import Fact, ManipulationCue, TransactionFacts
from investigator.client import MockLlmClient
from investigator.schema import ChatResult
from store.main import SessionStore


def F(value, quote=None, source="e1"):  # noqa: N802
    return Fact(value=value, source=source, quote=quote or value)


def _cfg(tmp_path) -> Config:
    cfg = Config()
    cfg.threat_intel.db_path = str(tmp_path / "intel.sqlite")
    cfg.assistant.db_path = str(tmp_path / "sessions.sqlite")
    cfg.assistant.allow_network = False
    cfg.assistant.allow_web_search = False
    return cfg


def _client(payload: dict) -> MockLlmClient:
    return MockLlmClient(Config(), [ChatResult(content=json.dumps(payload, ensure_ascii=False))])


def _case(tmp_path, facts: TransactionFacts, texts: dict[str, str], cached_results: dict[str, AnalysisResult] | None = None):
    cfg = _cfg(tmp_path)
    st = SessionStore(cfg)
    st.connect()
    sid = st.create_session()["id"]
    for eid, text in texts.items():
        st.add_attachment(sid, eid, f"{eid}.txt", "text", text=text)
        if cached_results and eid in cached_results:
            st.set_result_json(sid, eid, cached_results[eid].model_dump_json())
    st.add_facts(sid, facts.based_on, facts.model_dump_json(), "m")
    return cfg, st, sid


def _addr_result(eid: str, *, check: str = "geocode", status: str = "ok") -> AnalysisResult:
    return AnalysisResult(
        artifact_ref=eid,
        findings=[
            Finding(
                id="INTEL_ADDRESS",
                analyzer="threat_intel",
                category=Category.INTEL,
                severity=Severity.INFO,
                title="Địa chỉ cửa hàng",
                description="Kết quả kiểm tra địa chỉ",
                evidence={"target": "123 Lê Thanh Nghị, Hai Bà Trưng, Hà Nội", "check": check, "status": status},
                confidence=1.0,
            )
        ],
    )


# --------------------------------------------------------------------------- #
# 1. Contextual deposit softening for non-lodging (trusted ThinkPad shop)
# --------------------------------------------------------------------------- #
def test_trusted_shop_small_hold_deposit_softens_to_low_risk(tmp_path):
    eid = "e_shop_tp"
    facts = TransactionFacts(
        deal_type="electronics",
        product=F("ThinkPad X1 Carbon Gen 9", source=eid),
        asking_price=F("15 triệu", "15.000.000 đ", source=eid),
        asking_price_vnd=15_000_000,
        deposit=F("500k", "cọc trước 500k", source=eid),
        deposit_vnd=500_000,
        deposit_reason=F("cọc giữ máy cuối tuần qua lấy", source=eid),
        payment_method=F("gặp trực tiếp", "qua shop xem máy trực tiếp rồi thanh toán", source=eid),
        seller_name=F("Laptop ThinkPro - Nguyễn Minh Đức", source=eid),
        bank_account_number=F("19036789012", source=eid),
        bank_name=F("Techcombank", source=eid),
        account_holder=F("NGUYEN MINH DUC", source=eid),
        seller_requests=[F("cọc giữ máy", "cọc trước 500k giữ máy cuối tuần qua lấy nhé", source=eid)],
        based_on=[eid],
    )

    verified = [Check(target="123 Lê Thanh Nghị", kind="address", check="geocode", status="ok")]
    tx_findings = detect_transaction(facts, checks=verified)
    dep = next(f for f in tx_findings if f.id == "TXN_DEPOSIT_BEFORE_INSPECTION")
    assert dep.severity == Severity.LOW
    assert dep.confidence == 0.45

    cfg, st, sid = _case(
        tmp_path,
        facts,
        {eid: "Shop ThinkPad 123 Lê Thanh Nghị, cọc 500k giữ máy cuối tuần qua shop xem máy trực tiếp."},
        cached_results={eid: _addr_result(eid, check="geocode", status="ok")},
    )
    try:
        assessment = am.assess_case(st, sid, cfg)
    finally:
        st.close()

    assert assessment.verdict == CaseVerdict.LOW_RISK
    assert assessment.verdict not in (CaseVerdict.HIGH_RISK, CaseVerdict.SUSPICIOUS)
    assert assessment.transfer_gate is not None
    assert assessment.transfer_gate.action == "verify_and_cap"


def test_contextual_deposit_negative_controls_stay_medium_or_high():
    base = dict(
        deal_type="electronics",
        product=F("ThinkPad X1 Carbon Gen 9"),
        asking_price=F("15 triệu"),
        asking_price_vnd=15_000_000,
        deposit=F("500k", "cọc trước 500k"),
        deposit_vnd=500_000,
        deposit_reason=F("cọc giữ máy cuối tuần qua lấy"),
        payment_method=F("gặp trực tiếp", "qua shop xem máy trực tiếp rồi thanh toán"),
        seller_requests=[F("cọc giữ máy", "cọc trước 500k giữ máy cuối tuần qua lấy")],
    )

    # 1) place_reviews hit -> not softened
    complaint_checks = [
        Check(target="123 Lê Thanh Nghị", kind="address", check="geocode", status="ok"),
        Check(target="123 Lê Thanh Nghị", kind="address", check="place_reviews", status="hit"),
    ]
    f1 = detect_transaction(TransactionFacts(**base), checks=complaint_checks)
    dep1 = next(f for f in f1 if f.id == "TXN_DEPOSIT_BEFORE_INSPECTION")
    assert dep1.severity in (Severity.MEDIUM, Severity.HIGH)

    # 2) high deposit (3,000,000 > 1,000,000 and > 15%) -> not softened
    high_dep = {**base, "deposit": F("3 triệu", "cọc trước 3tr"), "deposit_vnd": 3_000_000}
    ok_checks = [Check(target="123 Lê Thanh Nghị", kind="address", check="geocode", status="ok")]
    f2 = detect_transaction(TransactionFacts(**high_dep), checks=ok_checks)
    dep2 = next(f for f in f2 if f.id == "TXN_DEPOSIT_BEFORE_INSPECTION")
    assert dep2.severity in (Severity.MEDIUM, Severity.HIGH)

    # 3) no verified address check -> not softened
    f3 = detect_transaction(TransactionFacts(**base), checks=None)
    dep3 = next(f for f in f3 if f.id == "TXN_DEPOSIT_BEFORE_INSPECTION")
    assert dep3.severity in (Severity.MEDIUM, Severity.HIGH)

    # 4) in-person inspection phrasing carried inside deposit_reason (when payment_method is None) still softens
    from_reason = TransactionFacts(
        deal_type="electronics",
        product=F("ThinkPad T14"),
        asking_price=F("12tr"),
        asking_price_vnd=12_000_000,
        deposit=F("500k", "cọc trước 500k"),
        deposit_vnd=500_000,
        deposit_reason=F("cọc giữ máy cuối tuần qua shop xem máy trực tiếp rồi thanh toán"),
    )
    dep4 = next(f for f in detect_transaction(from_reason, checks=ok_checks) if f.id == "TXN_DEPOSIT_BEFORE_INSPECTION")
    assert dep4.severity == Severity.LOW and dep4.confidence == 0.45

    # 5) Truncated quote 'giữ máy cuối tuần qua shop' + verified shop address still softens; 'không cho qua shop' blocks softening
    short_reason = TransactionFacts(
        deal_type="electronics",
        product=F("ThinkPad T14"),
        asking_price=F("12tr"),
        asking_price_vnd=12_000_000,
        deposit=F("500k", "cọc trước 500k"),
        deposit_vnd=500_000,
        deposit_reason=F("giữ máy cuối tuần qua shop"),
    )
    dep5 = next(f for f in detect_transaction(short_reason, checks=ok_checks) if f.id == "TXN_DEPOSIT_BEFORE_INSPECTION")
    assert dep5.severity == Severity.LOW and dep5.confidence == 0.45

    refused_shop = TransactionFacts(
        deal_type="electronics",
        product=F("ThinkPad T14"),
        asking_price=F("12tr"),
        asking_price_vnd=12_000_000,
        deposit=F("500k", "cọc trước 500k"),
        deposit_vnd=500_000,
        deposit_reason=F("giữ máy cuối tuần qua shop"),
        seller_claims=[F("không cho qua shop xem máy")],
    )
    f5_bad = {f.id: f for f in detect_transaction(refused_shop, checks=ok_checks)}
    assert "TXN_AVOIDS_MEETING" in f5_bad
    assert f5_bad["TXN_DEPOSIT_BEFORE_INSPECTION"].severity == Severity.HIGH

    # 6) Extractor deterministic fallback captures 'qua shop xem máy trực tiếp' when LLM omitted it
    extracted = ex.extract(
        {
            "e1": "Bán ThinkPad T14 giá 12tr, cọc trước 500k giữ máy cuối tuần qua shop xem máy trực tiếp thoải mái."
        },
        _client(
            {
                "deal_type": "electronics",
                "asking_price": {"value": "12tr", "source": "e1", "quote": "giá 12tr"},
                "deposit": {"value": "500k", "source": "e1", "quote": "cọc trước 500k"},
                "deposit_reason": {"value": "giữ máy cuối tuần qua shop", "source": "e1", "quote": "giữ máy cuối tuần qua shop"},
            }
        ),
    )
    assert any("qua shop xem máy" in c.quote.lower() for c in extracted.seller_claims)


# --------------------------------------------------------------------------- #
# 2. Lodging-specific rules
# --------------------------------------------------------------------------- #
def test_lodging_personal_account_and_urgent_deposit_raise_high_risk(tmp_path):
    eid = "e_hotel_scam"
    q_holder = "STK 09123456789 chủ TK NGUYEN VAN TUAN"
    q_urgent = "ck trước 1tr giữ phòng ngay kẻo hết phòng trong 15 phút"
    q_channel = "không qua Booking hay thanh toán tại quầy, chỉ ck trực tiếp"
    facts = TransactionFacts(
        deal_type="lodging",
        product=F("Khách sạn Mường Thanh Đà Lạt", "Phòng Deluxe Khách sạn Mường Thanh Đà Lạt", source=eid),
        asking_price=F("2 triệu", "2.000.000đ/đêm", source=eid),
        asking_price_vnd=2_000_000,
        deposit=F("1 triệu", "ck trước 1tr", source=eid),
        deposit_vnd=1_000_000,
        payment_method=F("chuyển khoản trước", q_channel, source=eid),
        account_holder=F("NGUYEN VAN TUAN", q_holder, source=eid),
        seller_name=F("Khách sạn Mường Thanh", source=eid),
        seller_requests=[
            F("cọc giữ phòng gấp", q_urgent, source=eid),
            F("từ chối qua sàn", q_channel, source=eid),
        ],
        manipulation_cues=[
            ManipulationCue(technique="time_pressure", source=eid, quote=q_urgent),
        ],
        based_on=[eid],
    )

    tx = detect_transaction(facts)
    by_id = {f.id: f for f in tx}
    assert "TXN_DEPOSIT_BEFORE_INSPECTION" not in by_id
    assert by_id["TXN_LODGING_PERSONAL_ACCOUNT"].severity == Severity.HIGH
    assert by_id["TXN_LODGING_PERSONAL_ACCOUNT"].confidence == 0.8
    assert by_id["TXN_LODGING_URGENT_DEPOSIT"].severity == Severity.HIGH
    assert by_id["TXN_LODGING_URGENT_DEPOSIT"].confidence == 0.8

    cfg, st, sid = _case(
        tmp_path,
        facts,
        {eid: f"Đặt phòng Khách sạn Mường Thanh Đà Lạt. {q_holder}. {q_urgent}. {q_channel}."},
    )
    try:
        assessment = am.assess_case(st, sid, cfg)
    finally:
        st.close()

    assert assessment.verdict in (CaseVerdict.HIGH_RISK, CaseVerdict.SUSPICIOUS)
    assert assessment.transfer_gate is not None
    reason_quotes = {
        loc.quote
        for r in assessment.reasons
        if r.finding_id in ("TXN_LODGING_PERSONAL_ACCOUNT", "TXN_LODGING_URGENT_DEPOSIT")
        for loc in r.where
    }
    assert q_holder in reason_quotes
    assert q_urgent in reason_quotes


def test_lodging_benign_corporate_account_without_urgency_raises_no_lodging_or_deposit_warnings():
    facts = TransactionFacts(
        deal_type="lodging",
        product=F("Phòng Deluxe Khách sạn Mường Thanh"),
        asking_price=F("2 triệu"),
        asking_price_vnd=2_000_000,
        deposit=F("500k", "cọc trước 500k giữ phòng"),
        deposit_vnd=500_000,
        payment_method=F("chuyển khoản công ty"),
        account_holder=F("CONG TY TNHH KHACH SAN MUONG THANH"),
        seller_name=F("Khách sạn Mường Thanh"),
        seller_requests=[F("cọc giữ phòng", "vui lòng đặt cọc 500k giữ phòng")],
    )
    ids = {f.id for f in detect_transaction(facts)}
    assert "TXN_LODGING_PERSONAL_ACCOUNT" not in ids
    assert "TXN_LODGING_URGENT_DEPOSIT" not in ids
    assert "TXN_DEPOSIT_BEFORE_INSPECTION" not in ids


# --------------------------------------------------------------------------- #
# 3. Extractor grounding of manipulation_cues, carry-over, and _infer_deal_type
# --------------------------------------------------------------------------- #
def test_extract_grounds_seller_cues_drops_buyer_and_hallucinated_and_carries_over():
    ev = {
        "e1": (
            "[left] Chỉ còn đúng 1 máy cuối cùng thôi bạn\n"
            "[right] Đừng hối mình nữa nhé, để mình suy nghĩ thêm\n"
            "Chuyển khoản trước 500k giữ máy cuối tuần qua lấy nha\n"
            "[left] Nếu không tin thì thôi khỏi mua, mình không quay video đâu"
        )
    }
    reply = {
        "deal_type": "electronics",
        "deposit": {"value": "500k", "source": "e1", "quote": "Chuyển khoản trước 500k"},
        "deposit_reason": {"value": "giữ máy cuối tuần qua lấy", "source": "e1", "quote": "giữ máy cuối tuần qua lấy"},
        "seller_verification_response": {
            "value": "từ chối quay video",
            "source": "e1",
            "quote": "Nếu không tin thì thôi khỏi mua, mình không quay video đâu",
        },
        "manipulation_cues": [
            {"technique": "artificial_scarcity", "source": "e1", "quote": "[left] Chỉ còn đúng 1 máy cuối cùng thôi bạn"},
            {"technique": "unverified_upfront", "source": "e1", "quote": "Chuyển khoản trước 500k giữ máy cuối tuần qua lấy nha"},
            {"technique": "time_pressure", "source": "e1", "quote": "Đừng hối mình nữa nhé"},  # from [right] buyer line!
            {"technique": "time_pressure", "source": "e1", "quote": "[right] Đừng hối mình nữa nhé"},  # explicit [right]
            {"technique": "authority_spoof", "source": "e1", "quote": "Shop uy tín bảo hành 10 năm"},  # hallucinated
        ],
    }
    facts = ex.extract(ev, _client(reply), model="m")

    assert facts.deal_type == "electronics"
    assert facts.deposit_reason is not None
    assert facts.seller_verification_response is not None
    assert "manipulation_cues" in facts.ungrounded
    assert [(c.technique, c.quote) for c in facts.manipulation_cues] == [
        ("artificial_scarcity", "[left] Chỉ còn đúng 1 máy cuối cùng thôi bạn"),
        ("unverified_upfront", "Chuyển khoản trước 500k giữ máy cuối tuần qua lấy nha"),
    ]

    # Carry-over when follow-up LLM reply omits fields while quotes stay in evidence
    followup = ex.extract(ev, _client({}), model="m", previous=facts)
    assert followup.deal_type == "electronics"
    assert followup.deposit_reason.quote == "giữ máy cuối tuần qua lấy"
    assert followup.seller_verification_response.quote == "Nếu không tin thì thôi khỏi mua, mình không quay video đâu"
    assert [(c.technique, c.quote) for c in followup.manipulation_cues] == [
        ("artificial_scarcity", "[left] Chỉ còn đúng 1 máy cuối cùng thôi bạn"),
        ("unverified_upfront", "Chuyển khoản trước 500k giữ máy cuối tuần qua lấy nha"),
    ]


def test_infer_deal_type_fallback_for_lodging_rental_and_electronics():
    lodging_facts = ex.extract(
        {"e1": "[left] Homestay view biển Đà Lạt, check-in 14h, cọc giữ phòng 500k"},
        _client({"deal_type": "other"}),
    )
    assert lodging_facts.deal_type == "lodging"

    rental_facts = ex.extract(
        {"e1": "[left] Cho thuê phòng trọ khép kín quận Cầu Giấy, tiền phòng hàng tháng 3tr"},
        _client({"deal_type": "other"}),
    )
    assert rental_facts.deal_type == "rental"

    elec_facts = ex.extract(
        {"e1": "[left] Bán ThinkPad X1 Carbon đẹp keng\n[right] Không phải khách sạn đâu"},
        _client({"deal_type": "other"}),
    )
    assert elec_facts.deal_type == "electronics"


# --------------------------------------------------------------------------- #
# 4. _drop_overlaps across _FAMILY and all 6 TXN_SE_* rules
# --------------------------------------------------------------------------- #
def test_drop_overlaps_deduplicates_family_and_respects_distinct_phrases():
    engine = am.RiskEngine(Config())

    f_pressure = Finding(
        id="TXN_PRESSURE",
        analyzer="transaction",
        category=Category.SCAM,
        severity=Severity.LOW,
        title="Hối thúc chốt nhanh",
        description="...",
        evidence={"facts": [{"value": "chốt nhanh", "source": "e1", "quote": "chốt nhanh kẻo hết"}]},
        confidence=0.6,
    )
    f_se_dup = Finding(
        id="TXN_SE_TIME_PRESSURE",
        analyzer="transaction",
        category=Category.SCAM,
        severity=Severity.MEDIUM,
        title="Ép quyết định gấp",
        description="...",
        evidence={"facts": [{"value": "time_pressure", "source": "e1", "quote": "chốt nhanh kẻo hết"}]},
        confidence=0.65,
    )
    kept1 = am._drop_overlaps([(f_pressure, None), (f_se_dup, None)], engine)
    assert [f.id for f in kept1] == ["TXN_PRESSURE"]

    # Distinct phrase: TXN_SE_TIME_PRESSURE survives and drops duplicate CONTENT_URGENCY
    f_se_distinct = Finding(
        id="TXN_SE_TIME_PRESSURE",
        analyzer="transaction",
        category=Category.SCAM,
        severity=Severity.MEDIUM,
        title="Ép quyết định gấp",
        description="...",
        evidence={"facts": [{"value": "time_pressure", "source": "e1", "quote": "chuyển trong 15 phút"}]},
        confidence=0.65,
    )
    f_content_urg = Finding(
        id="CONTENT_URGENCY",
        analyzer="content_nlp",
        category=Category.CONTENT,
        severity=Severity.MEDIUM,
        title="Ngôn ngữ thúc ép",
        description="...",
        evidence={"matched_phrases": ["chuyển trong 15 phút"]},
        confidence=0.7,
    )
    kept2 = am._drop_overlaps([(f_pressure, None), (f_se_distinct, None), (f_content_urg, "e1")], engine)
    assert [f.id for f in kept2] == ["TXN_PRESSURE", "TXN_SE_TIME_PRESSURE"]


@pytest.mark.parametrize(
    "technique,expected_sev,expected_conf",
    [
        ("artificial_scarcity", Severity.LOW, 0.6),
        ("time_pressure", Severity.MEDIUM, 0.65),
        ("channel_isolation", Severity.MEDIUM, 0.7),
        ("authority_spoof", Severity.MEDIUM, 0.7),
        ("unverified_upfront", Severity.MEDIUM, 0.75),
        ("cross_evidence_contradiction", Severity.MEDIUM, 0.7),
    ],
)
def test_all_six_se_techniques_map_correctly(technique, expected_sev, expected_conf):
    facts = TransactionFacts(
        manipulation_cues=[ManipulationCue(technique=technique, source="e1", quote="câu trích dẫn hợp lệ")]
    )
    findings = detect_transaction(facts)
    assert len(findings) == 1
    f = findings[0]
    assert f.id == f"TXN_SE_{technique.upper()}"
    assert f.severity == expected_sev
    assert f.confidence == expected_conf
    assert f.evidence["technique"] == technique
