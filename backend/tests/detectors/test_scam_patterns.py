"""Tests for ScamPatternsAnalyzer (VI + EN messaging-scam scripts).

Runs on the INSTALLED base stack only (no optional deps). We assert:
  * the fake Viettel Post chat fixture -> SCAM_PARCEL_SMISHING at HIGH,
  * the 'người thân vay tiền' chat fixture -> SCAM_FAMILY_IN_DISTRESS at HIGH,
  * Vietnamese typed WITHOUT accents matches the same scripts,
  * the benign transactional shipping email stays quiet (no HIGH/CRITICAL),
  * findings carry actionable evidence (matched phrases, defanged links, MITRE refs),
  * the analyzer degrades gracefully (INFO, never raises) on empty input.
"""

from __future__ import annotations

from pathlib import Path

from roles.guardrail.scam_patterns import ScamPatternsAnalyzer
from common.config import Config
from common.schema import EmailArtifact, SourceType
from common.schema import Severity
from roles.extractor.parser import parse_file
from roles.extractor.intake import ingest_text

FIXTURES = Path(__file__).parents[1] / "fixtures"


def _run_chat(name: str):
    art = ingest_text((FIXTURES / name).read_text(encoding="utf-8"), SourceType.CHAT)
    return art, ScamPatternsAnalyzer().analyze(art, Config())


def _run_text(text: str):
    return _by_id(ScamPatternsAnalyzer().analyze(ingest_text(text, SourceType.CHAT), Config()))


def _by_id(findings):
    return {f.id: f for f in findings}


# --------------------------------------------------------------------------- #
# Parcel smishing (fake Viettel Post)
# --------------------------------------------------------------------------- #
def test_parcel_smishing_high():
    art, findings = _run_chat("chat_giao_hang_gia.txt")
    by = _by_id(findings)
    assert "SCAM_PARCEL_SMISHING" in by
    f = by["SCAM_PARCEL_SMISHING"]
    assert f.severity == Severity.HIGH
    # parcel brand + urgency + an OFF-brand link (an on-brand tracking link would not count)
    sigs = set(f.evidence["signals"])
    assert {"brand", "urgency", "offdomain"} <= sigs
    assert f.evidence["matched_phrases"], "must surface the matched script phrases"
    # evidence keeps the accents as written, even though matching is accent-insensitive
    assert any("tạm giữ" in p or "hải quan" in p for p in f.evidence["matched_phrases"])
    # link is defanged in evidence — a report must never render a live href
    assert any("hxxps://" in x or "[.]" in x for x in f.evidence["links_defanged"])
    # MITRE mapping present; chat channel -> mobile phishing technique
    assert f.attack_technique == "T1660"
    assert f.defense_ref == "D3-MA"


def test_parcel_offbrand_domain_detected():
    # viettelpost.vn-giaolai.com must register as NOT Viettel Post (registrable domain).
    art, findings = _run_chat("chat_giao_hang_gia.txt")
    f = _by_id(findings)["SCAM_PARCEL_SMISHING"]
    assert "offdomain" in set(f.evidence["signals"])


# --------------------------------------------------------------------------- #
# Family in distress ('người thân vay tiền')
# --------------------------------------------------------------------------- #
def test_family_in_distress_high():
    art, findings = _run_chat("chat_nguoi_than_vay_tien.txt")
    by = _by_id(findings)
    assert "SCAM_FAMILY_IN_DISTRESS" in by
    f = by["SCAM_FAMILY_IN_DISTRESS"]
    assert f.severity == Severity.HIGH
    # DNA of the script: kinship/new-number opener + transfer money move + urgency
    assert f.evidence["kinship_claim"] or f.evidence["new_number_opener"]
    assert f.evidence["money_terms"], "the transfer/amount ask must be captured"
    assert f.evidence["secrecy_plea"], "'đừng nói với bố' must be captured"
    assert f.attack_technique == "T1660"


def test_family_in_distress_new_number_captured():
    art, findings = _run_chat("chat_nguoi_than_vay_tien.txt")
    f = _by_id(findings)["SCAM_FAMILY_IN_DISTRESS"]
    assert f.evidence["new_number_opener"], "broken-phone/new-number opener should match"


def test_unaccented_vietnamese_matches():
    # scammers strip diacritics to dodge filters; the folded lexicon must still fire
    by = _run_text("Me oi con day, con doi so moi. Chuyen khoan gap giup con 2tr truoc 22h, "
                   "dung noi voi bo nhe")
    assert by["SCAM_FAMILY_IN_DISTRESS"].severity == Severity.HIGH


# --------------------------------------------------------------------------- #
# Benign transactional email stays quiet
# --------------------------------------------------------------------------- #
def test_benign_transactional_no_high():
    art = parse_file(str(FIXTURES / "benign_transactional.eml"))
    findings = ScamPatternsAnalyzer().analyze(art, Config())
    assert all(
        f.severity not in (Severity.HIGH, Severity.CRITICAL) for f in findings
    ), f"benign shipping mail escalated: {[(f.id, f.severity) for f in findings]}"


# --------------------------------------------------------------------------- #
# Bilingual / additional families
# --------------------------------------------------------------------------- #
def test_bank_otp_english():
    by = _run_text(
        "Your account has been blocked due to a suspicious login. Verify your account "
        "and confirm your details now: https://secure-bank-verify.example.com/login"
    )
    assert "SCAM_BANK_OTP" in by
    assert by["SCAM_BANK_OTP"].severity in (Severity.HIGH, Severity.MEDIUM)


def test_bank_otp_vietnamese():
    by = _run_text("Vietcombank: tài khoản của quý khách đã bị tạm khóa. Vui lòng cung cấp mã OTP "
                   "trong vòng 30 phút tại https://vietcombank-xacminh.com")
    assert by["SCAM_BANK_OTP"].severity == Severity.HIGH


def test_mistaken_transfer_scam():
    by = _run_text("Em lỡ chuyển nhầm 3.000.000đ vào tài khoản anh, anh hoàn lại giúp em số tiền đó nhé")
    assert "SCAM_BANK_OTP" in by


def test_investment_crypto():
    by = _run_text("Đầu tư đảm bảo vào tiền ảo, lợi nhuận 30% mỗi ngày. Nhắn mình nhé.")
    assert "SCAM_INVESTMENT_CRYPTO" in by


def test_prize_lottery():
    by = _run_text("Chúc mừng bạn đã trúng thưởng một chiếc iPhone. Nhận thưởng tại: http://claim.example.com")
    assert "SCAM_PRIZE_LOTTERY" in by


def test_fake_job_money_mule():
    by = _run_text("Tuyển cộng tác viên việc nhẹ tại nhà, thu nhập 500k/ngày, không cần kinh nghiệm. "
                   "Liên hệ Zalo.")
    assert "SCAM_FAKE_JOB" in by


# --------------------------------------------------------------------------- #
# Graceful degradation
# --------------------------------------------------------------------------- #
def test_empty_body_skips_gracefully():
    art = EmailArtifact(artifact_id="deadbeef", body_text=None)
    findings = ScamPatternsAnalyzer().analyze(art, Config())
    assert len(findings) == 1
    assert findings[0].id == "SCAM_PATTERNS_SKIPPED"
    assert findings[0].severity == Severity.INFO


def test_benign_plain_chat_quiet():
    # 'gặp' (meet) folds to the same letters as 'gấp' (urgent) — must not trip urgency/scams
    findings = ScamPatternsAnalyzer().analyze(
        ingest_text("Chào bạn! Mai 5 giờ mình đi cà phê nhé? Hẹn gặp lại.", SourceType.CHAT), Config())
    scam = [f for f in findings if f.id.startswith("SCAM_") and f.severity != Severity.INFO]
    assert not scam, f"benign chat produced scam findings: {[f.id for f in scam]}"


def test_brand_needs_whole_word_macbook_is_not_acb():
    from roles.guardrail.scam_patterns import _BANK_BRANDS, ScamPatternsAnalyzer

    a = ScamPatternsAnalyzer()
    assert a._brands_present("Bán MacBook Air M1, giá 12tr", _BANK_BRANDS) == []
    assert a._brands_present("chuyển vào ACB nhé", _BANK_BRANDS) == ["acb"]


def test_sale_payment_with_bank_name_is_not_a_bank_scam():
    by = _run_text("Bán MacBook giá 12tr, bạn chuyển khoản trước vào STK 0123456789 Vietcombank nhé")
    assert "SCAM_BANK_OTP" not in by
    # ...but the bank name together with an OTP ask still is
    assert "SCAM_BANK_OTP" in _run_text("Vietcombank: vui lòng cung cấp mã OTP để hoàn tất giao dịch")


def test_rental_needs_real_estate_words():
    by = _run_text("Mình ở xa nên không gặp được, bạn cọc trước 5tr giữ máy nhé")
    assert "SCAM_FAKE_RENTAL" not in by          # a MacBook deposit is not a rental
    assert "SCAM_FAKE_RENTAL" not in _run_text("Mình đang ở xa, phí và thuế mình chịu, bạn cọc trước nhé")
    by = _run_text("Cho thuê căn hộ 2PN, mình đang ở nước ngoài, bạn đặt cọc trước mình gửi chìa khoá")
    assert "SCAM_FAKE_RENTAL" in by
    for normal in ("Cho thuê phòng trọ 3tr/tháng, mình đang ở xa nên bạn đặt cọc 1tr để giữ phòng nhé",
                   "Cho thuê nhà nguyên căn quận 7, liên hệ chính chủ", "Cho thuê căn hộ, tiền cọc 1 tháng"):
        assert "SCAM_FAKE_RENTAL" not in _run_text(normal)
    assert "SCAM_FAKE_RENTAL" in _run_text("Cho thuê phòng trọ, đang ở xa không dẫn xem phòng được, bạn đặt cọc trước nhé")


def test_community_warning_is_a_medium_unverified_report_and_bank_notices_do_not_fire():
    f = _run_text("CẢNH BÁO CHO CÁC BẠN SINH VIÊN. NÊN NÉ CÔNG TY BÊN DƯỚI, KHÔNG BỊ BÀO SỨC LỰC.")["SCAM_COMMUNITY_WARNING"]
    assert f.severity == Severity.MEDIUM and len(f.evidence["matched_phrases"]) == 3
    assert _run_text("Mình bị quỵt lương ở đây")["SCAM_COMMUNITY_WARNING"].severity == Severity.LOW
    for benign in ("Vietcombank cảnh báo: không cung cấp mã OTP cho bất kỳ ai.",
                   "Đơn của bạn bị báo giao trễ do bão.", "Bán iPhone 13 giá 9tr, nhận hàng rồi thanh toán."):
        assert "SCAM_COMMUNITY_WARNING" not in _run_text(benign)


def test_installment_promise_with_upfront_money_is_high_and_zero_down_alone_is_low():
    f = _run_text("IPhone 13 PRO MAX Quốc Tế - Hồ sơ tốt đưa trước 0đ - Hồ sơ xấu đưa trước 4tr3 bao duyệt 100%")["SCAM_LOAN_UPFRONT"]
    assert f.severity == Severity.HIGH and any("4tr3" in p for p in f.evidence["matched_phrases"])
    notes = f.evidence["phrase_notes"]
    assert {notes[p] for p in f.evidence["matched_phrases"]} == {"Lời hứa bao duyệt dù hồ sơ xấu", "Đòi đưa tiền trước để được duyệt"}
    assert _run_text("13PRO MAX 128/256/512 GÓP Bao Nợ Xấu")["SCAM_LOAN_UPFRONT"].severity == Severity.LOW
    for benign in ("Bán iPhone 13 giá 9tr, cọc trước 500k giữ máy.", "Trả góp qua thẻ tín dụng, duyệt trong 15 phút.",
                   "Hồ sơ tốt đưa trước 0đ, góp qua Home Credit"):
        assert "SCAM_LOAN_UPFRONT" not in _run_text(benign)


def _page(text):
    from roles.extractor.intake import ingest_text
    from common.schema import SourceType
    return ingest_text(text, SourceType.URL)


def test_page_reviews_with_many_complaints_are_flagged():
    from common.config import load_config
    from roles.guardrail.scam_patterns import ScamPatternsAnalyzer
    page = ("Bán iPhone 15 giá rẻ\nĐánh giá\n"
            "Chuyển cọc xong shop chặn zalo luôn\n"
            "Không nhận được hàng, lừa đảo\n"
            "Shop lừa đảo, đừng mua\n"
            "Hàng giả, mất tiền oan\n")
    found = {f.id: f for f in ScamPatternsAnalyzer().analyze(_page(page), load_config())}
    f = found["SCAM_PAGE_COMPLAINTS"]
    assert f.severity == "high" and f.evidence["lines"] == 4


def test_scam_awareness_page_is_not_a_complaint_page():
    from common.config import load_config
    from roles.guardrail.scam_patterns import ScamPatternsAnalyzer
    page = ("Vietcombank cảnh báo lừa đảo\nPhòng chống lừa đảo trực tuyến\n"
            "Nhận diện thủ đoạn lừa đảo mới\nCách tránh bị lừa khi mua hàng online\n")
    ids = {f.id for f in ScamPatternsAnalyzer().analyze(_page(page), load_config())}
    assert "SCAM_PAGE_COMPLAINTS" not in ids
