from __future__ import annotations

from common.config import Config
from phases.investigator.schema import Resolver, Tool, params


def _t_lookup_threat_intel(args: dict, config: Config, resolver: Resolver) -> dict:
    from common.threat_feeds import ThreatIntelStore

    kind = args.get("kind")
    if kind not in ("url", "domain", "phone", "bank_account"):
        return {"status": "tool_error", "detail": f"unknown kind: {kind!r}"}
    store = ThreatIntelStore(config)
    try:
        rep = getattr(store, f"lookup_{kind}")(args.get("value") or "")
    finally:
        store.close()
    status = {"malicious": "hit", "clean": "ok"}.get(rep["reputation"], "no_match")
    return {"status": status, "detail": rep["detail"], "reputation": rep["reputation"], "sources": rep["sources"]}


def _t_check_bank_account(args: dict, config: Config, resolver: Resolver) -> dict:
    from phases.risk_detection.main import bank_account_reputation

    findings, checks = bank_account_reputation(
        None, [{"account_number": str(args.get("account_number") or ""), "bank_name": args.get("bank_name")}], config)
    if not checks:
        return {"status": "not_checked", "detail": "account number needs at least 6 digits"}
    c = checks[0]
    ac = config.assistant
    return {
        "status": c.status,
        "detail": c.detail,
        "account": c.target,
        "holder_name": args.get("holder_name"),
        "url": c.url,
        "web_searched": ac.allow_web_search,
        "reports": [f.evidence.get("results") or f.evidence.get("sources") for f in findings],
    }


TOOLS = [
    Tool("lookup_threat_intel", None,
         "Tra offline một url, tên miền, số điện thoại hay tài khoản ngân hàng trong danh sách lừa đảo/phishing cục bộ. "
         "status 'hit' = bị liệt kê là độc hại, 'ok' = nằm trong danh sách tin cậy, 'no_match' = chưa biết.",
         params({"value": {"type": "string"},
               "kind": {"type": "string", "enum": ["url", "domain", "phone", "bank_account"]}}, ["value", "kind"]),
         _t_lookup_threat_intel),
    Tool("check_bank_account", None,
         "Kiểm tra số tài khoản nhận tiền (STK) có bị tố lừa đảo không: tra danh sách lừa đảo cục bộ trước, rồi (khi bật "
         "tìm kiếm web) tìm số đó trên web kèm các từ về lừa đảo. status 'hit' = đã bị tố lừa đảo.",
         params({"account_number": {"type": "string"},
               "bank_name": {"type": "string", "description": "tên ngân hàng hoặc BIN, không bắt buộc"},
               "holder_name": {"type": "string", "description": "tên chủ tài khoản, không bắt buộc"}},
              ["account_number"]),
         _t_check_bank_account),
]
