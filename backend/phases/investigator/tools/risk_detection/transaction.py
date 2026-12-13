from __future__ import annotations

import re
from typing import Optional

from common.textutils import compile_patterns as _rx
from common.textutils import fold_vi, match_phrases
from common.schema import Fact, Finding, Severity, TransactionFacts
from common.vietqr import format_vietqr_line, format_vnd
from phases.investigator.tools.risk_detection.channel import detect_channel_trust
from phases.investigator.tools.risk_detection.findings import transaction_finding
from phases.investigator.tools.risk_detection.signals import detect_manipulation_cues, detect_scam_signals
from phases.investigator.tools.risk_detection.visual import detect_visual_mismatch


_SECRET = r"(?:\botp\b|\bma\s+(?:xac\s+thuc|xac\s+nhan|bao\s+mat|kich\s+hoat|pin)\b|\bmat\s+khau\b|\bone[-\s]?time\s+(?:code|password)\b)"
_OTP = _rx(rf"\b(?:gui|doc|bao|chup|dua|cung\s+cap|chia\s+se|tiet\s+lo|nhan\s+(?:em|minh|cho)|cho\s+(?:em|minh|shop|anh|chi|ben\s+em))\b.{{0,40}}?{_SECRET}",
           rf"{_SECRET}.{{0,25}}\b(?:cho\s+(?:em|minh|shop|ben\s+em|toi)|qua\s+(?:zalo|tin\s+nhan|messenger))\b",
           r"\b(?:send|tell|share|give)\b.{0,30}\b(?:otp|one[-\s]?time\s+(?:code|password)|password)\b")
_CLAUSE = re.compile(r"[.!?;,\n]|\b(?:nhung|tuy nhien|but)\b")
_OTP_NOTICE = re.compile(
    r"\b(?:thong|dam|canh|no|may|he thong) bao\b"
    r"|\b(?:dat lai|khoi phuc|quen|doi) mat khau\b"
    r"|\b(?:toi|chung ta|he thong|ngan hang|ben em) (?:co the )?(?:thu )?gui\b"
    r"|\b(?:da|vua|se) gui\b")
_OTP_WARNING = re.compile(
    r"\b(?:(?:khong|ko|dung|chang)(?:\s+(?:bao gio|duoc|nen|can|yeu cau|de nghi|chia se|quy khach|ban))*"
    r"|never|do not|don't|(?:mat tien|mat tai khoan|lo thong tin).{0,40}\bneu)"
    r"\s+(?:gui|doc|bao|chup|dua|cung cap|chia se|tiet lo|cho|send|tell|share|give)\b")
_PREPAY = _rx(r"\b(?:dat|tien)\s+coc\b", r"\bcoc\s+(?:truoc|trc|giu)\b", r"\bchuyen\s+(?:khoan\s+|tien\s+)?(?:truoc|trc)\b",
              r"\bck\s+(?:truoc|trc)\b", r"\bthanh\s+toan\s+(?:truoc|trc)\b", r"\b(?:pay|deposit)\s+(?:first|upfront|in\s+advance)\b")
_PAY_TO_RECEIVE = _rx(
    r"\b(?:chuyen|nap|dong|gui)\b.{0,60}?\b(?:de|roi|moi|thi)\s+(?:(?:duoc|se)\s+)?(?:nhan\s+lai\s+(?:tien|ca\s+goc|goc|von|hoa\s+hong|loi\s+nhuan|so\s+tien|\d)|nhan\s+(?:hoa\s+hong|thuong|tien\s+lai|loi\s+nhuan)"
    r"|rut\s+(?:tien|duoc|ve)|hoan\s+(?:lai|tien)|mo\s+khoa|giai\s+ngan|xem\s+(?:phan\s+)?loi\s+nhuan)\b",
)
_SHIPPER = _rx(r"\b(?:shipper|buu\s+ta|nhan\s+vien\s+giao\s+hang|ben\s+giao\s+hang)\b")
_NOT_IN_HAND = _rx(r"\b(?:gui|de|bo|giao)\s+(?:goi\s+hang\s+|hang\s+|don\s+(?:hang\s+)?)?(?:o|tai|cho)\s+(?:cho\s+(?:cu|quen)|diem\s+quen|(?:quay\s+)?bao\s+ve"
                   r"|(?:quay\s+)?le\s+tan|cong|hang\s+xom|nha\s+ben\s+canh|nguoi\s+(?:nha|quen))\b")
_TRANSFER = _rx(r"\bchuyen\s+(?:khoan|tien)\b", r"\bck\b", r"\bstk\b", r"\bso\s+tai\s+khoan\b")
_SAFE_PAYMENT = _rx(r"\bcod\b", r"\bnhan\s+hang\s+(?:roi\s+)?(?:moi\s+)?(?:tra|thanh\s+toan)\b",
                    r"\bgap\s+(?:truc\s+tiep|mat)\b", r"\b(?:xem|kiem\s+tra)\s+(?:may|hang)\s+truc\s+tiep\b",
                    r"\bgiao\s+dich\s+truc\s+tiep\b", r"\bcash\s+on\s+delivery\b", r"\bin\s+person\b")
_AVOID_MEETING = _rx(r"\b(?:dang\s+)?o\s+xa\b", r"\bkhong\s+(?:the\s+)?gap\s+(?:duoc|truc\s+tiep|mat)\b",
                     r"\bchi\s+(?:ship|gui\s+hang|giao\s+qua)\b", r"\b(?:di\s+cong\s+tac|o\s+nuoc\s+ngoai)\b",
                     r"\bkhong\s+(?:cho\s+)?xem\s+(?:may|hang)\b",
                     r"\bkhong\s+(?:cho\s+|the\s+)?(?:qua|den|ghe|ra|toi)\s+(?:shop|cua\s+hang|tiem)\b",
                     r"\bcan'?t\s+meet\b", r"\bshipping\s+only\b")
_OFF_PLATFORM = _rx(r"\b(?:qua|sang|ib|inbox|nhan\s+tin|lien\s+he)\s+(?:qua\s+)?(?:zalo|telegram|facebook|fb|messenger)\b",
                    r"\bngoai\s+(?:san|app)\b", r"\bkhong\s+(?:qua|dung)\s+(?:san|shopee|lazada|cho\s+tot)\b",
                    r"\bhuy\s+don\b", r"\boutside\s+(?:the\s+)?(?:platform|app)\b")
_PRESSURE = _rx(r"\bkeo\s+(?:mat|het|nguoi\s+khac)\b", r"\bchot\s+(?:nhanh|ngay|lien)\b", r"\bnhanh\s+(?:len|tay)\b",
                r"\b(?:chi|con)\s+giu\s+(?:may\s+|hang\s+)?(?:den\s+|toi\s+|trong\s+)?(?:hom\s+nay|toi\s+nay|\d+\s*(?:h|gio|phut|tieng))\b",
                r"\bnhieu\s+nguoi\s+(?:hoi|dang\s+hoi|muon\s+mua)\b")
_EVADES_VERIFICATION = _rx(
    r"\btu\s+choi\b",
    r"\bne\s+tranh\b",
    r"\bvien\s+co\b",
    r"\bvong\s+vo\b",
    r"\blang\s+tranh\b",
    r"\bkhong\s+tin\s+thi\s+thoi\b",
    r"\bkhoi\s+mua\b",
    r"\bdi\s+cho\s+khac\b",
    r"\bphi\s+thoi\s+gian\b",
    r"\bdung\s+hoi\s+nhieu\b",
    r"\bhoi\s+lam\s+gi\s+nhieu\b",
    r"\bnoi\s+nong\b",
    r"\bgat\s+gong\b",
    r"\bdoa\s+chan\b",
    r"\bchan\s+tin\s+nhan\b",
    r"\bblock\b",
    r"\bcamera\s+hong\b",
    r"\bcam\s+hong\b",
    r"\bkhong\s+(?:the\s+)?(?:quay|goi\s+video|chup|gui|cho\s+xem|cho\s+test|cho\s+check|cho\s+kiem|cung\s+cap|can\s+chung\s+minh)\b",
    r"\bkhong\s+ranh\s+(?:quay|chup|goi|tiep)\b",
    r"\b(?:refuse|evade|hostile|declined\s+to\s+verify)\b",
)
_NOT_EVADING_VERIF = _rx(
    r"\bkhong\s+(?:tu\s+choi|ne\s+tranh)\b",
    r"\bdong\s+y\b",
    r"\bsan\s+sang\b",
    r"\bhop\s+tac\b",
    r"\bquay\s+(?:video\s+)?lien\b",
    r"\bgui\s+ngay\b",
    r"\bcho\s+(?:xem|test|kiem)\s+thoai\s+mai\b",
    r"\bcooperat",
)
_UNNEGATED_EVADE = re.compile(
    r"(?<!khong )\b(?:tu\s+choi|khong\s+quay|khong\s+goi|khong\s+cho\s+xem|khong\s+tin\s+thi\s+thoi|"
    r"khoi\s+mua|noi\s+nong|gat\s+gong|block|vien\s+co|ne\s+tranh)\b",
    re.IGNORECASE,
)

HIGH_DEPOSIT_RATIO = 0.3


def _hits(facts: list[Optional[Fact]], patterns) -> list[Fact]:
    return [f for f in facts if f is not None and match_phrases(f"{f.value} {f.quote}", patterns)]


def _requests_secret(fact: Fact, evidence: dict[str, str]) -> bool:
    # A shortened quote may omit the negation immediately before the request.
    source = fold_vi(evidence.get(fact.source) or fact.quote)[0].lower()
    for clause in _CLAUSE.split(fold_vi(fact.quote)[0].lower()):
        if not any(rx.search(clause) for rx in _OTP):
            continue
        for match in re.finditer(r"\s+".join(map(re.escape, clause.split())), source):
            prefix = _CLAUSE.split(source[max(0, match.start() - 100):match.start()])[-1]
            context = " ".join((prefix + clause).split())
            # Remove notification verbs but keep a separate request to send the code back.
            request = _OTP_NOTICE.sub("\n", context)
            if not any(rx.search(request) for rx in _OTP):
                continue
            if not _OTP_WARNING.search(context) or re.search(r"\bkhong\b.*\bthi\b.*\b(?:khoa|phat|huy)\b", context):
                return True
    return False


def _names_match(holder: str, seller: str) -> bool:
    h = re.findall(r"[a-z]+", fold_vi(holder)[0].lower())
    s = re.findall(r"[a-z]+", fold_vi(seller)[0].lower())
    return bool(h and s) and (h[-1] in s or s[-1] in h)


_IN_PERSON_SHOP = _rx(
    r"\b(?:qua|den|ghe|ra|toi)\s+(?:shop|cua\s+hang|tiem)\b",
    r"\b(?:xem|check|test|kiem\s+tra)\s+(?:may|hang)\s+(?:thoai\s+mai|truc\s+tiep|tai\s+cho)\b",
)
_HOLD_REASON = _rx(
    r"\b(?:giu\s+(?:may|hang|do|slot)|hen\s+(?:ngay|cuoi\s+tuan|qua\s+lay)|cuoi\s+tuan\s+(?:qua|len|ghe)|de\s+danh|cho\s+(?:qua|den)\s+lay)\b"
)
_BIZ_ACCOUNT = re.compile(
    r"\b(?:cong\s+ty|cty|tnhh|co\s+phan|cp|khach\s+san|hotel|resort|homestay|villa|hostel|du\s+lich|travel|hospitality|group|doanh\s+nghiep|ho\s+kinh\s+doanh|hkd|lodge|retreat)\b",
    re.IGNORECASE,
)
_LODGING_STOP = {
    "phong", "dat", "book", "booking", "khach", "san", "hotel", "resort", "homestay", "villa", "hostel",
    "dem", "view", "bien", "nui", "gia", "re", "combo", "voucher", "deluxe", "vip", "standard", "suite",
    "doi", "don", "family", "cuoi", "tuan", "da", "lat", "nang", "phu", "quoc", "nha", "trang", "vung",
    "tau", "ha", "noi", "hcm", "tp", "sapa", "hoi", "an",
}
_LODGING_EXPLICIT = re.compile(r"\b(?:khach\s+san|hotel|resort|villa)\b", re.IGNORECASE)
_LODGING_REFUSE_OFFICIAL = _rx(
    r"\bkhong\s+(?:nhan|cho)\s+thanh\s+toan\s+(?:tai\s+quay|khi\s+nhan\s+phong|qua\s+(?:booking|agoda|traveloka|app|san))\b",
    r"\bkhong\s+qua\s+(?:booking|agoda|traveloka|app|san)\b",
    r"\bchi\s+(?:nhan\s+)?(?:ck|chuyen\s+khoan)\s+truc\s+tiep\b",
)
_URL_IN_TEXT = re.compile(r"(?:https?://|www\.)\S+", re.IGNORECASE)

def _chk_field(c, name: str):
    return c.get(name) if isinstance(c, dict) else getattr(c, name, None)


def _verified_shop_address(checks: Optional[list]) -> bool:
    if not checks:
        return False
    if any(_chk_field(c, "check") == "place_reviews" and _chk_field(c, "status") == "hit" for c in checks):
        return False
    return any(
        (_chk_field(c, "check") == "geocode" and _chk_field(c, "status") == "ok")
        or (_chk_field(c, "check") == "place_reviews" and _chk_field(c, "status") in ("ok", "no_match"))
        for c in checks
    )


def _detect_lodging(
    facts: TransactionFacts,
    vietqrs: Optional[list[dict]],
    checks: Optional[list],
    prepay: list[Fact],
    pressure: list[Fact],
    off: list[Fact],
    seller_said: list[Fact],
) -> list[Finding]:
    out: list[Finding] = []
    holder_fact = facts.account_holder or next(
        (
            Fact(
                value=q["receiver_name"],
                source=q.get("_source") or "vietqr",
                quote=q.get("_quote") or q["receiver_name"],
            )
            for q in (vietqrs or [])
            if q.get("receiver_name")
        ),
        None,
    )
    if holder_fact and not _BIZ_ACCOUNT.search(fold_vi(holder_fact.value)[0].lower()):
        prop_text = fold_vi(
            " ".join(
                x for x in (
                    facts.product.value if facts.product else "",
                    facts.seller_name.value if facts.seller_name else "",
                )
                if x
            )
        )[0].lower()
        prop_tokens = {
            t for t in re.findall(r"[a-z]+", prop_text)
            if len(t) >= 2 and t not in _LODGING_STOP
        }
        holder_tokens = set(re.findall(r"[a-z]+", fold_vi(holder_fact.value)[0].lower()))
        if (
            _LODGING_EXPLICIT.search(prop_text)
            or (prop_tokens and not (prop_tokens & holder_tokens))
            or (facts.seller_name and not _names_match(holder_fact.value, facts.seller_name.value))
        ):
            out.append(transaction_finding(
                "TXN_LODGING_PERSONAL_ACCOUNT",
                Severity.HIGH,
                "Đặt phòng nhưng chuyển cọc vào tài khoản cá nhân",
                "Giao dịch đặt khách sạn/cơ sở lưu trú nhưng yêu cầu chuyển tiền vào STK đứng tên cá nhân khác tên cơ sở — đây là dấu hiệu rất phổ biến của bẫy fanpage/link đặt phòng giả.",
                [f for f in (holder_fact, facts.product, facts.seller_name) if f],
                confidence=0.8,
                recommendation="Gọi trực tiếp hotline chính thức trên Google Maps/website của cơ sở lưu trú để xác nhận đúng tài khoản nhận cọc trước khi chuyển.",
            ))

    has_urgency = bool(pressure) or any(
        c.technique in ("time_pressure", "artificial_scarcity") for c in facts.manipulation_cues
    )
    refuse_official = _hits(seller_said + [facts.payment_method, facts.deposit_reason], _LODGING_REFUSE_OFFICIAL)
    has_unverified_link = (
        any(_URL_IN_TEXT.search(f.quote) for f in facts.seller_requests)
        or any(
            _chk_field(c, "kind") in ("domain", "link") and _chk_field(c, "status") == "hit"
            for c in (checks or [])
        )
    )
    has_bad_channel = (
        bool(off)
        or bool(refuse_official)
        or has_unverified_link
        or any(c.technique == "channel_isolation" for c in facts.manipulation_cues)
        or any(f.id == "TXN_LODGING_PERSONAL_ACCOUNT" for f in out)
    )
    if prepay and has_urgency and has_bad_channel:
        se_cite = [
            Fact(value=c.technique, source=c.source, quote=c.quote)
            for c in facts.manipulation_cues
            if c.technique in ("time_pressure", "artificial_scarcity", "channel_isolation")
        ]
        cite = [f for f in [*prepay, *pressure, *off, *refuse_official, *se_cite] if f is not None]
        out.append(transaction_finding(
            "TXN_LODGING_URGENT_DEPOSIT",
            Severity.HIGH,
            "Thúc chuyển cọc đặt phòng gấp qua kênh chưa xác thực",
            "Người bán hối thúc chuyển cọc giữ phòng gấp kèm kênh thanh toán cá nhân, link lạ hoặc từ chối thanh toán tại quầy / nền tảng chính thức.",
            cite,
            confidence=0.8,
            recommendation="Không chuyển cọc gấp. Hãy kiểm tra phòng qua ứng dụng đặt phòng chính thức hoặc gọi thẳng lễ tân từ số niêm yết trên Google Maps.",
        ))
    return out


def detect_transaction(
    facts: TransactionFacts,
    vietqrs: Optional[list[dict]] = None,
    checks: Optional[list] = None,
    product_visions: Optional[list[dict]] = None,
    evidence: Optional[dict[str, str]] = None,
) -> list[Finding]:
    out: list[Finding] = []
    seller_said = facts.seller_requests + facts.seller_claims

    otp = [f for f in facts.seller_requests if _requests_secret(f, evidence or {})]
    if otp:
        out.append(transaction_finding("TXN_OTP_REQUEST", Severity.CRITICAL, "Bên kia xin mã OTP / mật khẩu",
                        "Bên kia yêu cầu tiết lộ thông tin có thể dùng để chiếm tài khoản.", otp, confidence=0.9,
                        recommendation="Không gửi OTP hay mật khẩu cho người khác."))

    spoken = seller_said + [facts.payment_method, facts.deposit_reason] + [
        Fact(value=c.technique, source=c.source, quote=c.quote) for c in facts.manipulation_cues]
    pay_to_get = _hits(spoken, _PAY_TO_RECEIVE)
    if pay_to_get:
        out.append(transaction_finding("TXN_PAY_TO_RECEIVE", Severity.CRITICAL, "Phải chuyển tiền trước mới được nhận tiền",
                        "Bên kia bắt chuyển hoặc nạp tiền để được nhận hoa hồng, lợi nhuận, rút tiền hay hoàn tiền. "
                        "Đây là lõi của lừa làm nhiệm vụ, đầu tư giả và lừa hoàn tiền.", pay_to_get, confidence=0.9,
                        recommendation="Không chuyển thêm đồng nào. Tiền thật không bao giờ cần nạp trước để được rút ra."))

    shipper = _hits(seller_said, _SHIPPER)
    unseen = _hits(seller_said, _NOT_IN_HAND)
    transfer = _hits([facts.payment_method] + facts.seller_requests, _TRANSFER)
    if shipper and unseen and transfer:
        out.append(transaction_finding("TXN_SHIPPER_TRANSFER_UNSEEN", Severity.HIGH,
                        "Người tự xưng shipper đòi chuyển khoản cho hàng bạn chưa cầm trên tay",
                        "Hàng được nói là đã để ở chỗ khác (chỗ cũ, bảo vệ, lễ tân…) và bạn bị yêu cầu chuyển khoản ngay. "
                        "Đây là kịch bản giả shipper phổ biến.", shipper + unseen + transfer, confidence=0.8,
                        recommendation="Chỉ trả tiền khi đã cầm đúng kiện hàng của bạn, và kiểm tra đơn trên app của shop hoặc đơn vị giao hàng."))

    prepay =([facts.deposit] if facts.deposit else []) + _hits(facts.seller_requests + [facts.payment_method], _PREPAY)
    safe = _hits([facts.payment_method, facts.deposit_reason] + facts.seller_requests, _SAFE_PAYMENT)
    avoid = _hits(seller_said + [facts.payment_method, facts.deposit_reason], _AVOID_MEETING)
    if prepay and facts.deal_type != "lodging":
        in_person = safe or _hits(
            [facts.payment_method, facts.deposit_reason, facts.deposit] + seller_said,
            _IN_PERSON_SHOP,
        )
        hold_reason = _hits(
            [facts.deposit_reason, facts.deposit] + facts.seller_requests + facts.seller_claims,
            _HOLD_REASON,
        )
        small_hold_deposit = bool(
            facts.deposit_vnd
            and facts.asking_price_vnd
            and 0 < facts.deposit_vnd <= 1_000_000
            and (facts.deposit_vnd / facts.asking_price_vnd) <= 0.15
        )
        if _verified_shop_address(checks) and in_person and not avoid and small_hold_deposit and hold_reason:
            out.append(transaction_finding(
                "TXN_DEPOSIT_BEFORE_INSPECTION",
                Severity.LOW,
                "Đặt cọc nhỏ giữ hàng tại shop có địa chỉ rõ ràng",
                f"Mức cọc nhỏ ({format_vnd(facts.deposit_vnd)}, <= 15% giá bán) để giữ hàng hẹn qua xem trực tiếp tại shop có địa chỉ trên bản đồ. Vẫn kiểm tra đúng chủ shop và máy thực tế trước khi thanh toán.",
                [f for f in (prepay + in_person + hold_reason) if f],
                confidence=0.45,
                recommendation="Kiểm tra đúng chủ tài khoản của shop trước khi chuyển cọc nhỏ và test kỹ máy tại cửa hàng.",
            ))
        else:
            sev = Severity.MEDIUM if safe else Severity.HIGH
            out.append(transaction_finding("TXN_DEPOSIT_BEFORE_INSPECTION", sev, "Đòi cọc trước khi xem hàng",
                            "Người bán đòi tiền trước khi bạn xem hàng"
                            + (" — dù có COD/gặp mặt, cọc 'giữ hàng' vẫn là chiêu quen thuộc." if safe
                               else ", không COD, không gặp mặt — đúng kịch bản lừa cọc."),
                            prepay + safe, confidence=0.6 if safe else 0.8,
                            recommendation="Chỉ trả tiền sau khi xem hàng tận nơi hoặc nhận COD có kiểm hàng."))
    if avoid:
        out.append(transaction_finding("TXN_AVOIDS_MEETING", Severity.HIGH if prepay else Severity.MEDIUM,
                        "Người bán né gặp mặt / xem hàng",
                        "Người bán nói không gặp được hoặc không cho xem hàng"
                        + (" mà vẫn đòi tiền trước." if prepay else "."),
                        avoid, confidence=0.7,
                        recommendation="Đòi xem hàng (gặp trực tiếp, gọi video, hoặc COD có kiểm hàng) trước khi trả tiền."))

    if facts.deposit_vnd and facts.asking_price_vnd and facts.deposit_vnd > HIGH_DEPOSIT_RATIO * facts.asking_price_vnd:
        ratio = facts.deposit_vnd / facts.asking_price_vnd
        out.append(transaction_finding("TXN_HIGH_DEPOSIT_RATIO", Severity.MEDIUM, f"Tiền cọc bằng {ratio:.0%} giá bán",
                        f"Cọc trên {HIGH_DEPOSIT_RATIO:.0%} giá bán là bất thường với hàng cũ.", [f for f in (facts.deposit, facts.asking_price) if f],
                        confidence=0.7, recommendation="Đừng cọc nhiều; thoả thuận trả tiền khi nhận hàng.",
                        deposit_vnd=facts.deposit_vnd, asking_price_vnd=facts.asking_price_vnd,
                        ratio=round(ratio, 3)))

    if facts.account_holder and facts.seller_name and not _names_match(facts.account_holder.value,
                                                                         facts.seller_name.value):
        out.append(transaction_finding("TXN_ACCOUNT_NAME_MISMATCH", Severity.MEDIUM,
                        "Tên chủ tài khoản khác tên người bán",
                        "Tiền sẽ vào tài khoản đứng tên người khác — có thể là tài khoản thuê, cũng có thể là người nhà.", [facts.account_holder, facts.seller_name],
                        confidence=0.5,
                        recommendation="Hỏi vì sao tài khoản đứng tên người khác và kiểm tra chủ tài khoản."))

    off = _hits(facts.seller_requests, _OFF_PLATFORM)
    if off:
        out.append(transaction_finding("TXN_OFF_PLATFORM", Severity.MEDIUM, "Người bán kéo giao dịch ra ngoài sàn",
                        "Chuyển sang Zalo/Telegram hay trả tiền ngoài sàn là mất bảo vệ người mua.",
                        off, confidence=0.7,
                        recommendation="Giữ trao đổi và thanh toán trên sàn."))

    pressure = _hits(seller_said, _PRESSURE)
    if pressure:
        out.append(transaction_finding("TXN_PRESSURE", Severity.LOW, "Hối thúc chốt nhanh",
                        "Người bán ép quyết định gấp ('kẻo người khác mua', 'chốt nhanh').",
                        pressure, confidence=0.6,
                        recommendation="Cứ từ từ; người bán thật sẽ chờ bạn kiểm tra."))

    if facts.seller_verification_response is not None:
        resp_text = f"{facts.seller_verification_response.value} {facts.seller_verification_response.quote}"
        resp_folded = fold_vi(resp_text)[0].lower()
        if _hits([facts.seller_verification_response], _EVADES_VERIFICATION):
            is_coop = bool(_hits([facts.seller_verification_response], _NOT_EVADING_VERIF))
            if not (is_coop and not _UNNEGATED_EVADE.search(resp_folded)):
                out.append(transaction_finding(
                    "TXN_EVADES_VERIFICATION",
                    Severity.HIGH,
                    "Người bán né tránh / từ chối yêu cầu kiểm chứng",
                    "Người bán viện cớ, nổi nóng hoặc từ chối quay video, gọi kiểm tra hay cung cấp bằng chứng xác thực khi được hỏi.",
                    [facts.seller_verification_response],
                    confidence=0.8,
                    recommendation="Không chuyển tiền hay đặt cọc khi người bán né tránh kiểm chứng. Yêu cầu video call trực tiếp hoặc giao dịch COD đồng kiểm / gặp mặt.",
                ))

    if facts.deal_type == "lodging":
        out.extend(_detect_lodging(facts, vietqrs, checks, prepay, pressure, off, seller_said))

    if vietqrs:
        expected_fact = facts.deposit if facts.deposit_vnd else (facts.asking_price if facts.asking_price_vnd else None)
        expected_vnd = facts.deposit_vnd or facts.asking_price_vnd
        fact_acct_digits = re.sub(r"\D", "", facts.bank_account_number.value) if facts.bank_account_number else ""
        for qr in vietqrs:
            qr_src = qr.get("_source") or "vietqr"
            qr_quote = qr.get("_quote") or format_vietqr_line(qr)
            qr_amt = qr.get("amount_vnd")
            if qr_amt and expected_vnd and qr_amt > expected_vnd:
                cite = ([expected_fact] if expected_fact is not None else []) + [
                    Fact(value=format_vnd(qr_amt), source=qr_src, quote=qr_quote)
                ]
                out.append(transaction_finding(
                    "TXN_VIETQR_AMOUNT_MISMATCH", Severity.HIGH,
                    "Số tiền trong mã VietQR cao hơn thoả thuận",
                    f"Mã QR nhúng số tiền {format_vnd(qr_amt)}, cao hơn mức thoả thuận {format_vnd(expected_vnd)}.",
                    cite, confidence=0.85,
                    recommendation="Không quét mã QR có số tiền cao hơn thoả thuận; kiểm tra kỹ số tiền trước khi chuyển.",
                    qr_amount_vnd=qr_amt, expected_vnd=expected_vnd,
                ))
            qr_acct = qr.get("account_number")
            if fact_acct_digits and qr_acct:
                qr_digits = re.sub(r"\D", "", str(qr_acct))
                if qr_digits and fact_acct_digits != qr_digits:
                    out.append(transaction_finding(
                        "TXN_VIETQR_ACCOUNT_MISMATCH", Severity.MEDIUM,
                        "Số tài khoản trong mã VietQR khác với tin nhắn",
                        f"Tin nhắn ghi STK {facts.bank_account_number.value} nhưng mã VietQR chuyển tới STK {qr_acct}.",
                        [facts.bank_account_number, Fact(value=str(qr_acct), source=qr_src, quote=qr_quote)],
                        confidence=0.7,
                        recommendation="Kiểm tra lại lý do số tài khoản QR khác với số tài khoản đã nhắn trước khi chuyển.",
                    ))
    out.extend(detect_channel_trust(facts))
    out.extend(detect_manipulation_cues(facts))
    out.extend(detect_scam_signals(facts))
    out.extend(detect_visual_mismatch(facts, product_visions))
    return out
