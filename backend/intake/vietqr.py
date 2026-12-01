"""Offline EMVCo VietQR (NAPAS247) & legacy MoMo personal QR decoder / builder."""

from __future__ import annotations

import math
import re
from typing import Optional

VN_BANK_BINS: dict[str, str] = {
    "970436": "Vietcombank",
    "970422": "MB Bank",
    "970407": "Techcombank",
    "970418": "BIDV",
    "970415": "VietinBank",
    "970405": "Agribank",
    "970416": "ACB",
    "970423": "TPBank",
    "970432": "VPBank",
    "970403": "Sacombank",
    "970437": "HDBank",
    "970441": "VIB",
    "970448": "OCB",
    "970426": "MSB",
    "970443": "SHB",
    "970431": "Eximbank",
    "970440": "SeABank",
    "970428": "Nam A Bank",
    "970429": "SCB",
    "970449": "LPBank",
    "970452": "KienlongBank",
    "970454": "BVBank",
    "970412": "PVcomBank",
    "970430": "PGBank",
    "970425": "ABBank",
    "970409": "Bac A Bank",
    "970438": "BaoViet Bank",
    "970419": "NCB",
    "970427": "VietABank",
    "970433": "VietBank",
    "970400": "SaigonBank",
    "970406": "Vikki / DongA Bank",
    "970414": "MBV / OceanBank",
    "970408": "GPBank",
    "970444": "CBBank",
    "970446": "Co-opBank",
    "970439": "Public Bank",
    "970424": "Shinhan Bank",
    "970457": "Woori Bank",
    "970458": "UOB",
    "970442": "Hong Leong Bank",
    "970410": "Standard Chartered",
    "970434": "Indovina Bank",
    "970421": "VRB",
    "546034": "Cake by VPBank",
    "546035": "Ubank by VPBank",
    "963388": "Timo by BVBank",
    "971005": "Viettel Money",
    "970460": "Viettel Money",
    "971011": "VNPT Money",
    "971025": "MoMo",
}

_NAPAS_GUID = "A000000727"


def format_vnd(amount: int) -> str:
    """Format an integer VND amount as e.g. '5.000.000 đ'."""
    return f"{int(amount):,}".replace(",", ".") + " đ"


def crc16_ccitt(data: bytes) -> str:
    """CRC-16/CCITT-FALSE (poly 0x1021, init 0xFFFF) as 4 uppercase hex digits."""
    crc = 0xFFFF
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            if crc & 0x8000:
                crc = ((crc << 1) ^ 0x1021) & 0xFFFF
            else:
                crc = (crc << 1) & 0xFFFF
    return f"{crc:04X}"


def _tlv(tag: str, val: str) -> str:
    return f"{tag}{len(val):02d}{val}"


def parse_tlv(raw: str) -> dict[str, str]:
    """Strict bounds-checked EMVCo TLV parser; returns {} on any malformed input."""
    if not isinstance(raw, str) or not raw:
        return {}
    out: dict[str, str] = {}
    i, n = 0, len(raw)
    while i < n:
        if i + 4 > n:
            return {}
        tag = raw[i : i + 2]
        len_str = raw[i + 2 : i + 4]
        if not len_str.isdigit():
            return {}
        length = int(len_str)
        val_start = i + 4
        val_end = val_start + length
        if val_end > n:
            return {}
        out[tag] = raw[val_start:val_end]
        i = val_end
    return out


def build_vietqr(
    bank_bin: str,
    account_number: str,
    amount_vnd: Optional[int] = None,
    purpose: Optional[str] = None,
    receiver_name: Optional[str] = None,
) -> str:
    """Build a valid EMVCo NAPAS247 VietQR payload string with CRC-16/CCITT-FALSE."""
    acct_info = _tlv("00", bank_bin) + _tlv("01", account_number)
    tag38 = _tlv("00", _NAPAS_GUID) + _tlv("01", acct_info) + _tlv("02", "QRIBFTTA")
    parts = [
        _tlv("00", "01"),
        _tlv("01", "12" if amount_vnd else "11"),
        _tlv("38", tag38),
        _tlv("53", "704"),
    ]
    if amount_vnd is not None and amount_vnd > 0:
        parts.append(_tlv("54", str(int(amount_vnd))))
    parts.append(_tlv("58", "VN"))
    if receiver_name:
        parts.append(_tlv("59", receiver_name))
    if purpose:
        parts.append(_tlv("62", _tlv("08", purpose)))
    body = "".join(parts) + "6304"
    return body + crc16_ccitt(body.encode("ascii", "ignore"))


def _parse_momo_qr(s: str) -> Optional[dict]:
    parts = s.split("|")
    if len(parts) < 3:
        return None
    acct = parts[2].strip()
    if not acct or not re.fullmatch(r"\+?\d{6,20}", acct):
        return None
    name = parts[3].strip() if len(parts) > 3 else ""
    amt_or_none: Optional[int] = None
    note: Optional[str] = None
    last = parts[-1].strip()
    if last.isdigit() and int(last) >= 1000:
        amt_or_none = int(last)
    elif len(parts) >= 9:
        cand = parts[7].strip()
        if cand.isdigit() and int(cand) >= 1000:
            amt_or_none = int(cand)
        note = parts[8].strip() or None
    return {
        "standard": "momo_qr",
        "bank_bin": "971025",
        "bank_name": "MoMo",
        "account_number": acct,
        "receiver_name": name or None,
        "amount_vnd": amt_or_none,
        "currency": "VND",
        "purpose": note or None,
        "dynamic": bool(amt_or_none),
        "crc_valid": None,
    }


def _find_napas_sub(tlv: dict[str, str]) -> Optional[dict[str, str]]:
    candidate_tags = ["38"] + [f"{i:02d}" for i in range(26, 46) if i != 38]
    for tag in candidate_tags:
        raw = tlv.get(tag)
        if not raw:
            continue
        sub = parse_tlv(raw)
        if sub.get("00", "").upper() == _NAPAS_GUID:
            return sub
    return None


def parse_vietqr(raw: str) -> Optional[dict]:
    """Decode an EMVCo VietQR or legacy MoMo personal QR string, or return None."""
    if not isinstance(raw, str):
        return None
    s = raw.strip()
    if not s or "://" in s:
        return None

    if s.startswith("2|99|"):
        return _parse_momo_qr(s)

    if not s.startswith("000201"):
        return None

    tlv = parse_tlv(s)
    if not tlv:
        return None

    sub = _find_napas_sub(tlv)
    if not sub:
        return None

    acct_sub = parse_tlv(sub.get("01", ""))
    bank_bin = acct_sub.get("00", "").strip()
    account_number = acct_sub.get("01", "").strip()
    if not bank_bin or not account_number:
        return None

    amount_vnd: Optional[int] = None
    raw_amt = tlv.get("54", "").strip()
    if raw_amt:
        try:
            val = float(raw_amt)
            if math.isfinite(val) and val > 0:
                amount_vnd = int(val)
        except (ValueError, OverflowError):
            amount_vnd = None

    receiver_name = tlv.get("59") or None
    purpose: Optional[str] = None
    if "62" in tlv:
        addl = parse_tlv(tlv["62"])
        purpose = addl.get("08") or addl.get("01") or addl.get("05") or None

    crc_valid: Optional[bool] = None
    if "63" in tlv:
        if len(s) >= 8 and s[-8:-4] == "6304":
            expected_crc = crc16_ccitt(s[:-4].encode("utf-8"))
            crc_valid = expected_crc == tlv["63"].upper()
        else:
            idx = s.rfind("6304")
            if idx != -1:
                expected_crc = crc16_ccitt(s[: idx + 4].encode("utf-8"))
                crc_valid = expected_crc == tlv["63"].upper()

    currency_code = tlv.get("53", "704")
    return {
        "standard": "vietqr",
        "bank_bin": bank_bin,
        "bank_name": VN_BANK_BINS.get(bank_bin, f"Ngân hàng (BIN {bank_bin})"),
        "account_number": account_number,
        "service_code": sub.get("02"),
        "amount_vnd": amount_vnd,
        "currency": "VND" if currency_code == "704" else currency_code,
        "receiver_name": receiver_name,
        "purpose": purpose,
        "dynamic": tlv.get("01") == "12",
        "crc_valid": crc_valid,
    }


def format_vietqr_line(info: dict) -> str:
    """Render a compact single-line summary for evidence_text and quotes."""
    bank = info.get("bank_name") or info.get("bank_bin") or "?"
    acct = info.get("account_number") or "?"
    parts = [f"[vietqr] Ngân hàng: {bank} | STK: {acct}"]
    if info.get("receiver_name"):
        parts.append(f"Chủ TK: {info['receiver_name']}")
    if info.get("amount_vnd") is not None:
        parts.append(f"Số tiền QR: {format_vnd(info['amount_vnd'])}")
    if info.get("purpose"):
        parts.append(f"Nội dung: {info['purpose']}")
    return " | ".join(parts)
