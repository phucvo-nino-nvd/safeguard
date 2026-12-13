from __future__ import annotations

from common.schema import Fact, Finding, Severity, TransactionFacts
from phases.investigator.tools.risk_detection.findings import transaction_finding


_SE_RULES: dict[str, tuple[Severity, float, str, str, str]] = {
    "artificial_scarcity": (
        Severity.LOW,
        0.6,
        "Thao túng tâm lý: tạo khan hiếm giả",
        "Người bán tạo cảm giác sắp hết hàng/nhiều người hỏi để thúc ép bạn quyết định vội vàng.",
        "Giữ bình tĩnh kiểm chứng đầy đủ; không chuyển cọc chỉ vì sợ mất suất.",
    ),
    "time_pressure": (
        Severity.MEDIUM,
        0.65,
        "Thao túng tâm lý: ép quyết định gấp",
        "Người bán đặt giới hạn thời gian ngắn ép chuyển tiền ngay.",
        "Từ chối chuyển khoản khi đang bị hối thúc; dành thời gian kiểm tra kỹ thông tin.",
    ),
    "channel_isolation": (
        Severity.MEDIUM,
        0.7,
        "Thao túng tâm lý: kéo ra khỏi kênh có bảo vệ",
        "Người bán tìm cách chuyển giao dịch sang kênh riêng tư không có bảo vệ người mua.",
        "Giữ liên hệ và thanh toán qua nền tảng có bảo vệ hoặc giao dịch trực tiếp.",
    ),
    "authority_spoof": (
        Severity.MEDIUM,
        0.7,
        "Thao túng tâm lý: mượn danh uy tín / tổ chức",
        "Người bán viện dẫn danh nghĩa công ty/chính chủ/bên trung gian để tạo lòng tin nhận cọc.",
        "Tự tra cứu và gọi trực tiếp hotline chính thức của đơn vị được nhắc tới để đối chiếu.",
    ),
    "unverified_upfront": (
        Severity.MEDIUM,
        0.75,
        "Thao túng tâm lý: đòi trả trước không cho kiểm chứng",
        "Người bán yêu cầu chuyển tiền trước khi cho xem bằng chứng/mặt hàng/mã xác nhận hợp lệ.",
        "Không chuyển tiền trước khi kiểm tra trực tiếp hoặc nhận mã xác thực qua kênh chính thức.",
    ),
    "cross_evidence_contradiction": (
        Severity.MEDIUM,
        0.7,
        "Mâu thuẫn thông tin giữa các bằng chứng",
        "Các chi tiết về giá, địa điểm hoặc danh tính giữa bài đăng và tin nhắn không khớp nhau.",
        "Hỏi rõ điểm mâu thuẫn trước khi giao dịch; dừng ngay nếu người bán trả lời vòng vo.",
    ),
}


_SCAM_RULES: dict[str, tuple[str, Severity, str, str, str]] = {
    "fake_rental": (
        "SCAM_FAKE_RENTAL", Severity.MEDIUM,
        "Đòi cọc thuê nhà nhưng không cho xem nhà",
        "Người cho thuê đòi cọc cho một căn mà người thuê không được tới xem, thường hứa gửi chìa khoá sau khi nhận tiền.",
        "Chỉ cọc sau khi bạn hoặc người quen đã tới xem nhà, và ghi khoản cọc vào giấy tờ có tên, số điện thoại của chủ nhà.",
    ),
    "parcel_fee": (
        "SCAM_PARCEL_SMISHING", Severity.HIGH,
        "Kịch bản giả shipper (đòi phí giao hàng, giữ bưu kiện)",
        "Tin nhắn mạo danh đơn vị giao hàng, đòi một khoản phí để nhận hoặc giao lại bưu kiện.",
        "Đừng trả tiền hay mở link. Chỉ tra cứu đơn hàng trên app hoặc trang chính thức của đơn vị giao hàng, tự gõ địa chỉ.",
    ),
    "bank_otp": (
        "SCAM_BANK_OTP", Severity.HIGH,
        "Kịch bản lừa qua ngân hàng, OTP, chuyển khoản",
        "Bên kia xin mã OTP, mật khẩu, thông tin thẻ hoặc bắt 'xác minh tài khoản' qua link.",
        "Không bao giờ đưa mã OTP hay xác nhận thông tin qua link. Liên hệ ngân hàng qua app chính thức hoặc số in trên thẻ.",
    ),
    "fake_job": (
        "SCAM_FAKE_JOB", Severity.HIGH,
        "Tuyển dụng giả (việc nhẹ lương cao, cho mượn tài khoản)",
        "Lời mời việc dễ mà thu nhập cao, làm nhiệm vụ ăn hoa hồng, hoặc nhờ cho tiền đi qua tài khoản của bạn.",
        "Đừng nhận việc cho tiền đi qua tài khoản của bạn. Tự xác minh nhà tuyển dụng qua kênh khác.",
    ),
    "investment": (
        "SCAM_INVESTMENT_CRYPTO", Severity.HIGH,
        "Mồi nhử đầu tư, tiền ảo 'cam kết lợi nhuận'",
        "Lời mời đầu tư hứa lợi nhuận chắc chắn, thường qua sàn tiền ảo hoặc sàn giao dịch lạ.",
        "Bỏ qua lời mời đầu tư không mong đợi; kiểm tra 'sàn' hay 'công ty môi giới' trong danh sách được cấp phép của Ủy ban Chứng khoán Nhà nước trước khi tham gia.",
    ),
    "loan_upfront": (
        "SCAM_LOAN_UPFRONT", Severity.HIGH,
        "Bao duyệt trả góp nhưng đòi tiền trước",
        "Bên kia đòi một khoản phí trước khi khoản vay hay hồ sơ trả góp được duyệt.",
        "Không đưa tiền trước để 'bao duyệt'. Chỉ trả khi đã cầm máy và hợp đồng trả góp có tên công ty tài chính thật.",
    ),
    "prize_lottery": (
        "SCAM_PRIZE_LOTTERY", Severity.HIGH,
        "Mồi nhử trúng thưởng, xổ số, thẻ quà tặng",
        "Báo bạn trúng một giải chưa từng tham gia, rồi đòi phí hoặc thông tin để nhận.",
        "Không thể trúng giải mà mình chưa từng tham gia. Đừng bấm link hay cung cấp thông tin cá nhân, thông tin thanh toán.",
    ),
    "romance": (
        "SCAM_ROMANCE", Severity.MEDIUM,
        "Kịch bản lừa tình (tán tỉnh rồi hỏi tiền)",
        "Người quen qua mạng, chưa gặp mặt, bắt đầu hỏi vay hoặc nhờ chuyển tiền.",
        "Không bao giờ gửi tiền cho người chưa gặp mặt. Tìm ảnh của họ bằng Google Hình ảnh để xem có bị lấy ảnh người khác không.",
    ),
    "family_distress": (
        "SCAM_FAMILY_IN_DISTRESS", Severity.HIGH,
        "Giả người thân đổi số, cần tiền gấp",
        "Người tự nhận là người thân, nhắn từ số mới và cần tiền gấp.",
        "Gọi cho người thân bằng số bạn đã biết trước khi gửi tiền. Hỏi một câu chỉ người đó mới trả lời được.",
    ),
    "tech_support": (
        "SCAM_TECH_SUPPORT", Severity.HIGH,
        "Giả hỗ trợ kỹ thuật, dọa 'thiết bị bị nhiễm virus'",
        "Báo thiết bị bị nhiễm virus hoặc lỗi, bắt gọi số lạ hay cài phần mềm điều khiển từ xa.",
        "Hãng thật không tự liên hệ báo máy bạn nhiễm virus. Đừng gọi số đó hay cho người lạ điều khiển máy từ xa.",
    ),
    "threat": (
        "CONTENT_THREAT", Severity.MEDIUM,
        "Đe dọa hậu quả để ép làm theo",
        "Dọa khoá tài khoản, báo công an hoặc kiện nếu không làm theo.",
        "Đừng làm theo lời đe dọa trong tin nhắn; tự kiểm tra tài khoản qua kênh chính thức.",
    ),
    "community_warning": (
        "SCAM_COMMUNITY_WARNING", Severity.MEDIUM,
        "Có người cảnh báo về bên này",
        "Bằng chứng có lời người khác cảnh báo rằng người bán hay tài khoản này lừa đảo. Đây là phản ánh chưa được xác minh.",
        "Tìm tên, số điện thoại, tài khoản của bên này kèm từ 'lừa đảo' và đọc các phản ánh khác.",
    ),
}

KEYWORD_GUESSES = frozenset(rule[0] for rule in _SCAM_RULES.values()) | {
    "CONTENT_AUTHORITY_IMPERSONATION", "CONTENT_CREDENTIAL_REQUEST", "CONTENT_FINANCIAL_LURE",
    "CONTENT_GENERIC_GREETING", "CONTENT_URGENCY",
}


SCAM_THRESHOLD = 0.7


def detect_scam_signals(facts: TransactionFacts) -> list[Finding]:
    findings: list[Finding] = []
    for sig in facts.scam_signals:
        if sig.probability < SCAM_THRESHOLD or sig.family not in _SCAM_RULES:
            continue
        fid, sev, title, desc, rec = _SCAM_RULES[sig.family]
        findings.append(transaction_finding(
            fid, sev, title, f"{desc} AI đọc cả cuộc trò chuyện và đánh giá khả năng khoảng {sig.probability:.0%}.",
            [], confidence=sig.probability, recommendation=rec, probability=sig.probability, model=facts.scam_model,
        ))
    return findings


def detect_manipulation_cues(facts: TransactionFacts) -> list[Finding]:
    grouped: dict[str, list[Fact]] = {}
    for cue in facts.manipulation_cues:
        if cue.technique not in _SE_RULES:
            continue
        grouped.setdefault(cue.technique, []).append(
            Fact(value=cue.technique, source=cue.source, quote=cue.quote)
        )
    findings: list[Finding] = []
    for tech, cite in grouped.items():
        sev, conf, title, desc, rec = _SE_RULES[tech]
        findings.append(transaction_finding(
            f"TXN_SE_{tech.upper()}",
            sev,
            title,
            desc,
            cite,
            confidence=conf,
            recommendation=rec,
            technique=tech,
        ))
    return findings
