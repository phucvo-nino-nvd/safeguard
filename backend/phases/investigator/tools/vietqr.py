from __future__ import annotations

from common.config import Config
from phases.investigator.schema import Resolver, Tool, params


def _t_parse_vietqr(args: dict, config: Config, resolver: Resolver) -> dict:
    from common.vietqr import parse_vietqr

    info = parse_vietqr(args.get("payload") or "")
    if not info:
        return {"status": "no_match", "detail": "not a VietQR / MoMo QR payload"}
    if info.get("crc_valid") is False:
        return {"status": "hit", "detail": "CRC checksum mismatch: the QR payload was altered", **info}
    return {"status": "ok", "detail": None, **info}


TOOLS = [
    Tool("parse_vietqr", None,
         "Giải mã chuỗi payload VietQR (EMVCo) hoặc QR MoMo thành BIN/tên ngân hàng, số tài khoản, số tiền, "
         "tên người nhận và nội dung chuyển khoản. status 'hit' nếu checksum sai (QR bị sửa).",
         params({"payload": {"type": "string"}}, ["payload"]),
         _t_parse_vietqr),
]
