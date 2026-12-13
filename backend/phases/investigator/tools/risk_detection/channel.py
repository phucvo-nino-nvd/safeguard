from __future__ import annotations

import re
from datetime import date, datetime, timezone
from typing import Optional

from common.textutils import fold_vi
from common.schema import Fact, Finding, Severity, TransactionFacts
from phases.investigator.tools.risk_detection.findings import transaction_finding


_COUNT_MULT = re.compile(r"(\d+(?:[.,]\d+)?)\s*(k|nghin|ngan|m|tr|trieu)\b")
_COUNT_PLAIN = re.compile(r"(\d+(?:[.,]\d{3})+|\d+)")
_DMY_DATE = re.compile(r"\b(\d{1,2})[/\-.](\d{1,2})[/\-.](\d{4})\b")
_VI_DMY_DATE = re.compile(r"\b(?:ngay\s+)?(\d{1,2})\s+thang\s+(\d{1,2})(?:\s*,?\s*(?:nam\s+)?)(\d{4})\b")
_MY_DATE = re.compile(r"\b(?:thang\s+)?(\d{1,2})\s*(?:[/\-,]|nam\s+)\s*(\d{4})\b")
_YEAR_ONLY = re.compile(r"\b(19\d{2}|20\d{2})\b")
_REL_ZERO = re.compile(r"\b(?:vua\s+tao|moi\s+tao|hom\s+nay|just\s+created)\b")
_REL_AGE = re.compile(r"\b(\d+)\s*(ngay|days?|tuan|weeks?|thang|months?|nam|years?)\b")
_LOW_TRUST_BADGE = re.compile(
    r"(?:\b(?:tai\s+khoan\s+moi|nick\s+moi|moi\s+tham\s+gia|moi\s+tao|"
    r"khoa\s+trang\s+ca\s+nhan|locked\s+profile|khong\s+co\s+bai\s+viet|"
    r"chua\s+xac\s+thuc|it\s+tuong\s+tac)\b|"
    r"\b0\s*(?:bai\s+viet|ban\s+be|nguoi\s+theo\s+doi|followers?|posts?)\b)",
    re.IGNORECASE,
)
_ZERO_POSTS = re.compile(
    r"(?:\b0\s*(?:bai\s+viet|bai|posts?)\b|\bkhong\s+co\s+bai\s+viet\b|\bchua\s+co\s+bai\b)",
    re.IGNORECASE,
)


def _parse_members_count(text: str) -> Optional[int]:
    s = fold_vi(text or "")[0].lower()
    if m := _COUNT_MULT.search(s):
        num = float(m.group(1).replace(",", "."))
        mult = 1_000_000 if m.group(2) in ("m", "tr", "trieu") else 1_000
        return round(num * mult)
    if m := _COUNT_PLAIN.search(s):
        return int(re.sub(r"[.,]", "", m.group(1)))
    return None


def _parse_channel_age_days(text: str, *, today: Optional[date] = None) -> Optional[int]:
    today = today or datetime.now(timezone.utc).date()
    s = fold_vi(text or "")[0].lower()
    if _REL_ZERO.search(s):
        return 0
    parsed: Optional[date] = None
    try:
        if m := (_DMY_DATE.search(s) or _VI_DMY_DATE.search(s)):
            parsed = date(int(m.group(3)), int(m.group(2)), int(m.group(1)))
        elif m := _REL_AGE.search(s):
            n, unit = int(m.group(1)), m.group(2)
            mult = 1 if unit.startswith("ngay") or unit.startswith("day") else (
                7 if unit.startswith("tuan") or unit.startswith("week") else (
                    30 if unit.startswith("thang") or unit.startswith("month") else 365
                )
            )
            return n * mult
        elif m := _MY_DATE.search(s):
            parsed = date(int(m.group(2)), int(m.group(1)), 1)
        elif m := _YEAR_ONLY.search(s):
            year = int(m.group(1))
            if year >= today.year:
                return None
            parsed = date(year, 1, 1)
    except ValueError:
        return None
    if parsed is None:
        return None
    return max(0, (today - parsed).days)


def detect_channel_trust(facts: TransactionFacts, *, today: Optional[date] = None) -> list[Finding]:
    ch = facts.channel_profile
    if ch is None:
        return []
    reasons_vi: list[str] = []
    cite: list[Fact] = []

    members = (
        _parse_members_count(f"{ch.members_count.value} {ch.members_count.quote}")
        if ch.members_count else None
    )
    age_days = (
        _parse_channel_age_days(
            f"{ch.created_or_active_since.value} {ch.created_or_active_since.quote}",
            today=today,
        )
        if ch.created_or_active_since else None
    )

    if ch.channel_kind == "fb_group":
        if members is not None and members < 500:
            reasons_vi.append(f"nhóm ít thành viên ({members})")
            cite.append(ch.members_count)
        if age_days is not None and age_days < 90:
            reasons_vi.append(f"nhóm mới lập ({age_days} ngày)")
            cite.append(ch.created_or_active_since)
        if ch.posts_per_day and _ZERO_POSTS.search(
            fold_vi(f"{ch.posts_per_day.value} {ch.posts_per_day.quote}")[0].lower()
        ):
            reasons_vi.append("nhóm không có bài viết / tương tác")
            cite.append(ch.posts_per_day)
    else:
        if age_days is not None and age_days < 90:
            reasons_vi.append(f"tài khoản/trang mới tạo ({age_days} ngày)")
            cite.append(ch.created_or_active_since)
        if members is not None and members < 50:
            reasons_vi.append(f"ít bạn bè/người theo dõi ({members})")
            cite.append(ch.members_count)

    bad_badges = [
        b for b in ch.badges
        if _LOW_TRUST_BADGE.search(fold_vi(f"{b.value} {b.quote}")[0].lower())
    ]
    if bad_badges:
        reasons_vi.append(", ".join(b.value for b in bad_badges))
        cite.extend(bad_badges)

    if not reasons_vi:
        return []
    if ch.name:
        cite = [ch.name, *cite]
    sev = Severity.MEDIUM if len(reasons_vi) >= 2 else Severity.LOW
    conf = 0.65 if len(reasons_vi) >= 2 else 0.55
    return [transaction_finding(
        "CHANNEL_LOW_TRUST",
        sev,
        "Kênh / tài khoản bán hàng có độ tin cậy thấp",
        f"Phát hiện dấu hiệu kênh bán hàng kém tin cậy: {'; '.join(reasons_vi)}.",
        cite,
        confidence=conf,
        recommendation="Kiểm tra kỹ lịch sử hoạt động, đánh giá độc lập và chỉ giao dịch COD đồng kiểm hoặc gặp trực tiếp.",
        channel_kind=ch.channel_kind,
        reasons=reasons_vi,
    )]
