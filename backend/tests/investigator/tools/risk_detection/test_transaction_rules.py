from __future__ import annotations

from phases.investigator.tools.risk_detection.transaction import detect_transaction
from common.schema import Severity
from common.schema import Fact, TransactionFacts


def F(value, quote=None, source="e1"):  # noqa: N802
    return Fact(value=value, source=source, quote=quote or value)


def _ids(facts):
    return {f.id: f.severity for f in detect_transaction(facts)}


def test_classic_deposit_scam_script():
    facts = TransactionFacts(
        asking_price=F("12,5 triệu", "Giá 12tr5"), asking_price_vnd=12_500_000,
        deposit=F("5 triệu", "cọc trước 5tr"), deposit_vnd=5_000_000,
        payment_method=F("chuyển khoản trước"),
        account_holder=F("TRAN THI HOA"), seller_name=F("Bình Nguyễn"),
        seller_claims=[F("ở xa không gặp được", "Mình ở xa nên không gặp được")],
        seller_requests=[F("cọc trước giữ máy", "bạn cọc trước 5tr giữ máy nhé, kẻo người khác mua"),
                         F("nhắn qua zalo", "ib qua Zalo cho nhanh"),
                         F("gửi mã OTP", "gửi mình mã xác nhận để chốt đơn")])
    assert _ids(facts) == {
        "TXN_OTP_REQUEST": Severity.CRITICAL,
        "TXN_DEPOSIT_BEFORE_INSPECTION": Severity.HIGH,
        "TXN_AVOIDS_MEETING": Severity.HIGH,
        "TXN_HIGH_DEPOSIT_RATIO": Severity.MEDIUM,
        "TXN_ACCOUNT_NAME_MISMATCH": Severity.MEDIUM,
        "TXN_OFF_PLATFORM": Severity.MEDIUM,
        "TXN_PRESSURE": Severity.LOW,
    }
    otp = next(f for f in detect_transaction(facts) if f.id == "TXN_OTP_REQUEST")
    assert otp.evidence["facts"][0]["quote"] == "gửi mình mã xác nhận để chốt đơn"


def test_cod_meeting_seller_raises_nothing():
    facts = TransactionFacts(
        asking_price=F("8 triệu"), asking_price_vnd=8_000_000,
        payment_method=F("gặp trực tiếp", "gặp trực tiếp xem máy rồi trả tiền"),
        account_holder=F("NGUYEN VAN BINH"), seller_name=F("Bình Nguyễn"),
        seller_claims=[F("máy zin")])
    assert detect_transaction(facts) == []


def test_deposit_with_cod_is_softened_and_avoid_alone_is_medium():
    facts = TransactionFacts(deposit=F("200k", "cọc 200k phí giữ hàng"), deposit_vnd=200_000,
                             payment_method=F("COD"),
                             seller_claims=[F("chỉ ship", "mình chỉ ship thôi")])
    assert _ids(facts)["TXN_DEPOSIT_BEFORE_INSPECTION"] == Severity.MEDIUM
    assert _ids(TransactionFacts(seller_claims=[F("đang ở xa")]))["TXN_AVOIDS_MEETING"] == Severity.MEDIUM


def test_missing_facts_are_not_safety():
    assert detect_transaction(TransactionFacts()) == []


def test_benign_phrases_do_not_trigger():
    facts = TransactionFacts(seller_claims=[F("hẹn gặp lại bạn"), F("mình gặp được chiều nay")],
                             seller_requests=[F("nhắn mình khi tới nơi")])
    assert detect_transaction(facts) == []


def test_teencode_trc_counts_as_truoc():
    for quote in ("giữ cho b qua lấy thì cọc trc mình nữa ạ", "b ck trc giúp mình nha", "chuyển khoản trc nhé"):
        facts = TransactionFacts(seller_requests=[F(quote)])
        assert "TXN_DEPOSIT_BEFORE_INSPECTION" in _ids(facts), quote


def test_pay_to_receive_is_critical():
    task = TransactionFacts(seller_requests=[F("chuyển khoản nhận hoa hồng", "Anh chuyển khoản đến tài khoản bên em đưa để nhận lại cả gốc lẫn hoa hồng")])
    invest = TransactionFacts(seller_claims=[F("nạp rồi xem lợi nhuận", "Chị chuyển 50 triệu trước, rồi xem phần lợi nhuận trong hệ thống")])
    refund = TransactionFacts(seller_requests=[F("chuyển để hoàn", "Anh chuyển 2 triệu xác minh để được hoàn tiền nhé")])
    for facts in (task, invest, refund):
        assert _ids(facts).get("TXN_PAY_TO_RECEIVE") == Severity.CRITICAL
    normal = TransactionFacts(payment_method=F("chuyển khoản"),
                              seller_requests=[F("chuyển cọc rồi nhận hàng", "Bạn chuyển cọc rồi mình gửi hàng, nhận hàng thì trả nốt")])
    assert "TXN_PAY_TO_RECEIVE" not in _ids(normal)
    message_back = TransactionFacts(seller_requests=[F("chuyển rồi nhắn lại", "Anh/chị chuyển khoản tiền cọc rồi nhắn lại để bên em kiểm tra đơn")])
    assert "TXN_PAY_TO_RECEIVE" not in _ids(message_back)


def test_shipper_transfer_for_unseen_parcel():
    facts = TransactionFacts(payment_method=F("chuyển khoản tiền hàng"),
                             seller_claims=[F("shipper của shop", "Em là shipper giao hàng của shop"),
                                            F("gửi chỗ cũ", "Em gửi hàng ở chỗ cũ rồi nhé")])
    assert _ids(facts).get("TXN_SHIPPER_TRANSFER_UNSEEN") == Severity.HIGH
    in_hand = TransactionFacts(payment_method=F("chuyển khoản tiền hàng"),
                               seller_claims=[F("shipper của shop", "Em là shipper giao hàng của shop")])
    assert "TXN_SHIPPER_TRANSFER_UNSEEN" not in _ids(in_hand)


def test_otp_only_when_the_seller_wants_the_code():
    def ids(quote):
        return {f.id for f in detect_transaction(TransactionFacts(seller_requests=[F(quote, quote)]))}
    assert "TXN_OTP_REQUEST" in ids("anh đọc giúp em mã OTP vừa gửi về máy nhé")
    assert "TXN_OTP_REQUEST" in ids("chụp mã xác thực gửi qua zalo cho em")
    assert "TXN_OTP_REQUEST" not in ids("sau đó xác nhận bằng mã OTP trên ứng dụng")
    assert "TXN_OTP_REQUEST" not in ids("Không cung cấp OTP cho bất kỳ ai")
    assert "TXN_OTP_REQUEST" not in ids("Never share your password")
    assert "TXN_OTP_REQUEST" in ids("Đừng chia sẻ OTP với ai, nhưng gửi OTP cho em để xác minh")
    assert "TXN_OTP_REQUEST" in ids("Nếu anh không gửi mã OTP thì tài khoản bị khóa")
    assert "TXN_OTP_REQUEST" not in ids("vào mục Đơn đã thắng, mã giao dịch [mã giao dịch], rồi chọn chuyển khoản")


def test_password_reset_notices_and_requests_to_send_the_code_back():
    for text, quote in [
        ("Đảm bảo mật khẩu mới khác mật khẩu cũ", "bảo mật khẩu mới khác mật khẩu cũ"),
        ("Hệ thống báo mật khẩu không đúng", "báo mật khẩu không đúng"),
        ("Tôi đã gửi mã xác minh đặt lại mật khẩu qua SMS", "gửi mã xác minh đặt lại mật khẩu"),
        ("Hệ thống sẽ gửi OTP đến máy của anh", "gửi OTP"),
        ("Chúng ta có thể thử gửi mã xác nhận qua tin nhắn", "gửi mã xác nhận"),
    ]:
        facts = TransactionFacts(seller_requests=[F("gửi mật khẩu", quote)])
        assert "TXN_OTP_REQUEST" not in {f.id for f in detect_transaction(facts, evidence={"e1": text})}, text

    for request in ("Tôi vừa gửi OTP rồi bạn đọc mã OTP cho em", "Em gửi OTP ngay nhé",
                    "Để đặt lại mật khẩu hãy gửi mã xác nhận cho tôi", "Báo mã OTP cho mình"):
        assert "TXN_OTP_REQUEST" in _ids(TransactionFacts(seller_requests=[F(request)])), request
