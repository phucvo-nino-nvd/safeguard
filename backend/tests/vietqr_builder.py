from __future__ import annotations

from typing import Optional

from common.vietqr import _NAPAS_GUID, crc16_ccitt


def _tlv(tag: str, val: str) -> str:
    return f"{tag}{len(val):02d}{val}"


def build_vietqr(
    bank_bin: str,
    account_number: str,
    amount_vnd: Optional[int] = None,
    purpose: Optional[str] = None,
    receiver_name: Optional[str] = None,
) -> str:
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
