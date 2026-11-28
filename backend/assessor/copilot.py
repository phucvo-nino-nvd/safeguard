"""Active Verification Copilot: build ready-to-send verification messages and category checklists."""

from __future__ import annotations

import re
from typing import Optional

from assessor.schema import Check, VerificationKit, VerificationMessage
from core.textutils import fold_vi
from detectors.main import _names_match, _verified_shop_address
from extractor.schema import TransactionFacts

_RX_THINKPAD = re.compile(r"\bthinkpad\b")
_RX_LAPTOP = re.compile(
    r"\b(?:macbook|laptop|latitude|xps|elitebook|probook|zenbook|vivobook|rog|dell|asus|hp)\b"
)
_RX_PHONE = re.compile(
    r"\b(?:iphone|samsung|galaxy|xiaomi|oppo|pixel|dien\s+thoai|smartphone)\b"
)
_RX_CAMERA = re.compile(
    r"\b(?:may\s+anh|camera|canon|sony|fujifilm|nikon|ong\s+kinh|lens)\b"
)
_RX_LODGING = re.compile(
    r"\b(?:khach\s+san|homestay|resort|villa|dat\s+phong|book\s+phong|hotel)\b"
)
_RX_RENTAL = re.compile(
    r"\b(?:phong\s+tro|thue\s+phong|thue\s+nha|thue\s+tro|can\s+ho|chung\s+cu|nha\s+nguyen\s+can)\b"
)

_CHECKLISTS: dict[str, list[str]] = {
    "laptop": [
        "Kiểm tra BIOS/UEFI có khóa supervisor, Computrace hay MDM quản lý từ xa không.",
        "Đối chiếu số Serial mặt đáy máy khớp với thông số trong dxdiag / msinfo32.",
        "Mở màn hình nền trắng và nền đen kiểm tra điểm chết, ám ố và hở sáng.",
        "Chạy lệnh powercfg /batteryreport kiểm tra độ chai pin và chu kỳ sạc.",
        "Kiểm tra toàn bộ bàn phím, loa, webcam, cổng USB/Type-C và tình trạng ốc nắp đáy.",
    ],
    "phone": [
        "Kiểm tra máy có dính iCloud ẩn hoặc khóa quản lý từ xa MDM (Bỏ qua từ xa) khi đặt lại.",
        "Test Face ID / Touch ID và True Tone hoạt động ổn định.",
        "Tra IMEI trên trang chủ hãng, kiểm tra % pin và lịch sử thay thế linh kiện trong Cài đặt.",
        "Kiểm tra màn hình, loa trong/ngoài, micro và camera trước/sau.",
        "Không nhận máy gắn mác nguyên seal qua ship nếu chưa được bóc hộp kiểm tra trực tiếp.",
    ],
    "camera": [
        "Đọc số Shutter Count (từ ảnh RAW chụp mới nhất) xem có khớp lời rao không.",
        "Chụp thử nền trắng ở khẩu f/16-f/22 để kiểm tra bụi và vết xước sensor.",
        "Soi đèn pin qua thấu kính kiểm tra rễ tre/mốc và test lấy nét AF ở mọi tiêu cự.",
        "Kiểm tra các vòng xoay, khe thẻ nhớ, cổng sạc và vết cấn móp ở ngàm ống kính.",
    ],
    "lodging": [
        "Gọi số hotline chính thức trên Google Maps của khách sạn (không gọi số trong tin nhắn lạ) xác nhận tên cơ sở và mã phòng.",
        "Đối chiếu STK cọc — cảnh giác nếu chuyển vào tài khoản cá nhân thay vì tài khoản doanh nghiệp/khách sạn.",
        "Đọc đánh giá 1-2 sao mới nhất và kiểm tra lịch sử fanpage xem có mới lập hay đổi tên bất thường không.",
        "Không bấm link thanh toán lạ ngoài Booking/Agoda/Traveloka hoặc trang chủ chính thức.",
    ],
    "rental": [
        "Tới xem phòng trực tiếp cùng người thân hoặc bạn bè vào ban ngày.",
        "Đối chiếu CCCD người cho thuê với giấy tờ ủy quyền hoặc sổ hồng chính chủ.",
        "Chỉ đặt cọc khi đã có hợp đồng ghi rõ điều khoản hoàn cọc và các chi phí phát sinh.",
        "Chụp ảnh đồng hồ điện nước và hiện trạng nội thất khi bàn giao.",
    ],
    "general": [
        "Video call trực tiếp quay rõ món hàng cùng tờ giấy viết tay tên bạn + ngày hôm nay.",
        "Yêu cầu giao dịch gặp mặt kiểm tra tận tay hoặc ship COD có mở gói đồng kiểm.",
        "Đối chiếu đúng tên chủ tài khoản ngân hàng nhận tiền với người bán.",
        "Không chuyển cọc gấp trước sức ép thời gian hay lời dọa 'có người khác lấy'.",
    ],
}


def _match_category(folded: str) -> tuple[str, str]:
    """Match normalized lowercase text against product/transaction category patterns."""
    if _RX_THINKPAD.search(folded):
        return ("laptop", "Laptop / ThinkPad")
    if _RX_LAPTOP.search(folded):
        return ("laptop", "Laptop cũ")
    if _RX_PHONE.search(folded):
        return ("phone", "Điện thoại / iPhone")
    if _RX_CAMERA.search(folded):
        return ("camera", "Máy ảnh / Ống kính")
    if _RX_LODGING.search(folded):
        return ("lodging", "Đặt phòng khách sạn / Homestay")
    if _RX_RENTAL.search(folded):
        return ("rental", "Thuê nhà / Phòng trọ")
    return ("general", "Giao dịch đồ cũ")


def _seller_only_text(evidence_texts: Optional[list[str]]) -> str:
    """Join non-[right] lines across evidence texts so buyer chatter cannot shift category."""
    lines: list[str] = []
    for text in evidence_texts or []:
        for ln in (text or "").splitlines():
            if not ln.lstrip().lower().startswith("[right]"):
                lines.append(ln)
    return " ".join(lines)


def _detect_category(
    facts: Optional[TransactionFacts],
    product_visions: list[dict],
    evidence_texts: Optional[list[str]] = None,
) -> tuple[str, str]:
    """Infer product/transaction category key and Vietnamese display label."""
    if facts is not None:
        if facts.deal_type == "lodging":
            return ("lodging", "Đặt phòng khách sạn / Homestay")
        if facts.deal_type == "rental":
            return ("rental", "Thuê nhà / Phòng trọ")

    parts: list[str] = []
    if facts is not None:
        if facts.product is not None:
            parts.extend([facts.product.value, facts.product.quote])
        for c in facts.seller_claims:
            parts.extend([c.value, c.quote])
    for v in product_visions:
        if isinstance(v, dict) and v.get("item_detected"):
            parts.append(str(v["item_detected"]))

    cat, label = _match_category(fold_vi(" ".join(p for p in parts if p))[0].lower())
    if facts is not None and facts.product is None and (cat == "general" or label == "Laptop cũ"):
        fallback_parts: list[str] = []
        if facts.seller_name is not None:
            fallback_parts.append(facts.seller_name.value)
        if facts.channel_profile and facts.channel_profile.name is not None:
            fallback_parts.append(facts.channel_profile.name.value)
        seller_text = _seller_only_text(evidence_texts)
        if seller_text:
            fallback_parts.append(seller_text)
        fb_cat, fb_label = _match_category(fold_vi(" ".join(p for p in fallback_parts if p))[0].lower())
        if cat == "general" and fb_cat != "general":
            return (fb_cat, fb_label)
        if label == "Laptop cũ" and fb_label == "Laptop / ThinkPad":
            return (fb_cat, fb_label)
    return (cat, label)


def _collect_missing_angles(product_visions: list[dict]) -> list[str]:
    """Collect up to 3 deduplicated missing angles across product vision reports."""
    seen: set[str] = set()
    out: list[str] = []
    for v in product_visions:
        if not isinstance(v, dict):
            continue
        for angle in v.get("missing_angles") or []:
            text = str(angle).strip()
            key = fold_vi(text)[0].lower()
            if text and key not in seen:
                seen.add(key)
                out.append(text)
                if len(out) >= 3:
                    return out
    return out


def build_verification_kit(
    facts: Optional[TransactionFacts],
    missing: list[str],
    checks: list[Check],
    product_visions: list[dict],
    *,
    evidence_texts: Optional[list[str]] = None,
) -> VerificationKit:
    """Build tailored copy-paste verification prompts and an inspection checklist."""
    category, label = _detect_category(facts, product_visions, evidence_texts=evidence_texts)
    messages: list[VerificationMessage] = []

    missing_angles = _collect_missing_angles(product_visions)
    if missing_angles and category != "lodging":
        angles_str = ", ".join(missing_angles)
        messages.append(VerificationMessage(
            label="Xin thêm góc ảnh còn thiếu",
            text=(
                f"Bạn chụp giúp mình thêm góc {angles_str}, đặt cạnh tờ giấy ghi tay tên mình và "
                "ngày hôm nay để mình xem rõ hơn trước khi chốt nhé."
            ),
            why="Xác nhận người bán đang cầm món hàng thực tế và kiểm tra các góc dễ giấu khuyết điểm.",
        ))

    if category == "lodging":
        messages.append(VerificationMessage(
            label="Xác minh mã đặt phòng qua tổng đài",
            text=(
                "Cho mình xin mã đặt phòng dự kiến, tên đầy đủ của cơ sở lưu trú và số lễ tân "
                "chính thức để mình gọi xác nhận tình trạng phòng trước khi chuyển cọc nhé."
            ),
            why="Gọi trực tiếp lễ tân theo số niêm yết trên Google Maps giúp phát hiện fanpage giả mạo.",
        ))
    elif category == "rental":
        messages.append(VerificationMessage(
            label="Hẹn xem phòng & kiểm tra chính chủ",
            text=(
                "Mình muốn hẹn lịch xem phòng trực tiếp và xem giấy tờ chính chủ/ủy quyền cho thuê "
                "trước khi ký hợp đồng đặt cọc nhé."
            ),
            why="Tránh bẫy chuyển cọc giữ phòng ảo khi chưa xem thực tế và xác minh chủ nhà.",
        ))
    else:
        focus = {
            "laptop": "rõ số serial mặt đáy và màn hình đang bật BIOS/dxdiag",
            "phone": "rõ số IMEI trong Cài đặt và màn hình hoạt động bình thường",
            "camera": "rõ thân máy, ngàm lens và màn hình thông số máy",
        }.get(category, "rõ chi tiết món hàng và số serial/mã máy")
        messages.append(VerificationMessage(
            label="Xin clip quay trực tiếp 10 giây",
            text=(
                f"Bạn quay giúp mình clip liền mạch 10 giây {focus}, đặt cạnh tờ giấy viết tay "
                "tên mình và ngày hôm nay nhé."
            ),
            why="Video quay liền mạch kèm giấy viết tay giúp loại trừ ảnh tải từ mạng hoặc ảnh cắt ghép.",
        ))

    account_mismatch = bool(
        facts
        and facts.account_holder
        and facts.seller_name
        and not _names_match(facts.account_holder.value, facts.seller_name.value)
    )
    missing_set = set(missing or [])

    if category == "lodging":
        messages.append(VerificationMessage(
            label="Xác nhận STK doanh nghiệp / thanh toán tại quầy",
            text=(
                "Khách sạn có số tài khoản mang tên công ty/cơ sở hoặc cho phép thanh toán khi "
                "nhận phòng / qua Booking, Agoda không ạ?"
            ),
            why="Đặt phòng nhưng chuyển cọc vào tài khoản cá nhân là dấu hiệu rủi ro rất cao.",
        ))
    elif not _verified_shop_address(checks):
        asks: list[str] = ["địa chỉ cụ thể để qua xem trực tiếp hoặc giao hàng COD đồng kiểm"]
        if "seller_identity" in missing_set:
            asks.append("tên thật/tài khoản chính chủ")
        if "payment_method" in missing_set:
            asks.append("hình thức thanh toán khi nhận hàng")
        if "asking_price" in missing_set:
            asks.append("giá chốt cuối cùng")
        if account_mismatch:
            asks.append("lý do tên chủ tài khoản nhận tiền khác tên người bán")
        messages.append(VerificationMessage(
            label="Hỏi địa chỉ & thỏa thuận COD đồng kiểm",
            text=f"Bạn cho mình xin {', '.join(asks)} trước khi giao dịch nhé.",
            why="Xác định điểm giao dịch thực tế và đảm bảo được kiểm tra hàng trước khi trả tiền.",
        ))
    elif account_mismatch or missing_set & {"seller_identity", "payment_method", "asking_price"}:
        asks = []
        if account_mismatch:
            asks.append("lý do tên chủ STK khác tên người bán")
        if "seller_identity" in missing_set:
            asks.append("tên và số điện thoại liên hệ chính thức")
        if "payment_method" in missing_set:
            asks.append("thỏa thuận COD đồng kiểm / trả tiền khi xem máy")
        if "asking_price" in missing_set:
            asks.append("giá bán chính xác")
        messages.append(VerificationMessage(
            label="Làm rõ thông tin còn thiếu trước khi thanh toán",
            text=f"Trước khi qua xem/nhận hàng, bạn xác nhận giúp mình {', '.join(asks)} nhé.",
            why="Đủ thông tin định danh và điều khoản thanh toán giúp giảm rủi ro tranh chấp.",
        ))
    elif len(messages) < 2:
        messages.append(VerificationMessage(
            label="Xác nhận giao dịch kiểm tra tận tay",
            text="Mình ưu tiên qua kiểm tra trực tiếp hoặc nhận COD đồng kiểm rồi mới thanh toán đủ nhé.",
            why="Chỉ trả tiền sau khi tận tay kiểm tra đúng sản phẩm như cam kết.",
        ))

    return VerificationKit(
        category_label=label,
        messages=messages[:3],
        checklist=list(_CHECKLISTS[category]),
    )
