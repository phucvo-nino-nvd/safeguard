"""Attach targeted tool results to the original evidence for the case UI."""
from __future__ import annotations

from common.schema import CaseAssessment, Check


def _checks(call: dict, result: dict, ids: list[str]) -> list[Check]:
    name, args = call["name"], call["args"]
    if name == "check_url_reputation":
        return [Check(target=args["url"], kind="link", check=source, evidence_ids=ids,
                      status=value["status"], detail=value.get("detail"))
                for source, value in (result.get("sources") or {}).items()
                if source in {"safe_browsing", "urlhaus", "virustotal"}]
    if name == "lookup_threat_intel":
        kind = args["kind"]
        target, check = args["value"], "blacklist"
        if kind == "url":
            kind = "link"
    elif name == "phish_agent":
        target, kind, check = args["url"], "link", "deep_probe"
    elif name == "expand_short_link":
        target, kind, check = args["url"], "link", "expand"
    elif name == "check_bank_account":
        target, kind, check = args["account_number"], "bank_account", "bank_account_reputation"
    elif name == "check_market_price":
        target, kind, check = args["product"], "product", "market_price"
    else:
        return []
    return [Check(target=target, kind=kind, check=check, evidence_ids=ids,
                  status=result.get("status", "tool_error"), url=result.get("url"),
                  detail=result.get("detail") or result.get("target_brand") or result.get("final_url"))]


def attach_results(assessment: CaseAssessment, results: list[tuple[dict, dict, list[str]]]) -> None:
    checks = {(c.check, c.target): c for c in assessment.checks}
    for call, result, ids in results:
        for item in _checks(call, result, ids):
            key = (item.check, item.target)
            if key not in checks or checks[key].status != "hit":
                checks[key] = item
    assessment.checks = list(checks.values())
    completed = {c.check for c in assessment.checks if c.status in ("hit", "no_match", "ok", "miss")}
    assessment.not_checked = [k for k in assessment.not_checked if k not in completed]
