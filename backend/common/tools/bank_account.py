from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor
from typing import Optional

from common.config import Config
from common.schema import Check, Finding, Severity, TransactionFacts
from common.textutils import defang
from common.threat_feeds import ThreatIntelStore
from common.tools.websearch import web_search
from common.vietqr import format_vietqr_line


SCAM_WORDS = re.compile(r"lừa|lua dao|scam|cảnh báo|canh bao|bóc phốt|boc phot|tố cáo|to cao", re.IGNORECASE)


def mentions_number(text: str, digits: str) -> bool:
    if not digits or not digits.isdecimal():
        return False
    number = r"[ \t.-]?".join(digits)
    return bool(re.search(rf"(?<!\d){number}(?!\d)", text))


def bank_account_reputation(
    facts: Optional[TransactionFacts],
    vietqrs: list[dict],
    config: Config,
) -> tuple[list[Finding], list[Check]]:
    accounts: dict[str, dict] = {}

    def register(raw_acct: Optional[str], bank_name: Optional[str], eid: Optional[str], quote: Optional[str]) -> None:
        digits = re.sub(r"\D", "", raw_acct or "")
        if len(digits) < 6:
            return
        entry = accounts.setdefault(digits, {"bank_name": None, "evidence_ids": [], "cite": None})
        if bank_name and not entry["bank_name"]:
            entry["bank_name"] = bank_name
        if eid and eid not in entry["evidence_ids"]:
            entry["evidence_ids"].append(eid)
        if entry["cite"] is None and eid:
            entry["cite"] = {"value": digits, "source": eid, "quote": quote or digits}

    if facts and facts.bank_account_number:
        register(
            facts.bank_account_number.value,
            facts.bank_name.value if facts.bank_name else None,
            facts.bank_account_number.source,
            facts.bank_account_number.quote,
        )
    for q in vietqrs:
        register(
            str(q.get("account_number") or ""),
            q.get("bank_name") or q.get("bank_bin"),
            q.get("_source"),
            q.get("_quote") or format_vietqr_line(q),
        )
    if not accounts:
        return [], []

    findings: list[Finding] = []
    checks: list[Check] = []

    store = ThreatIntelStore(config)
    db_ok = True
    tier1: dict[str, dict] = {}
    try:
        store.connect()
        for digits, info in accounts.items():
            tier1[digits] = store.lookup_bank_account(digits, bank=info["bank_name"])
    except Exception:  # noqa: BLE001
        db_ok = False
    finally:
        store.close()

    for digits, info in accounts.items():
        bank_name = info["bank_name"]
        display_stk = f"{bank_name} · {digits}" if bank_name else digits
        eids = info["evidence_ids"]
        cite = [info["cite"]] if info["cite"] else []

        rep = tier1.get(digits)
        if rep and rep["reputation"] == "malicious":
            findings.append(Finding(
                id="INTEL_MALICIOUS_BANK_ACCOUNT",
                analyzer="threat_intel",
                severity=Severity.HIGH,
                title=f"Số tài khoản '{display_stk}' nằm trong danh sách lừa đảo",
                description=f"Số tài khoản {display_stk} khớp danh sách cảnh báo lừa đảo nội bộ ({rep['detail']}).",
                evidence={
                    "account_number": digits,
                    "bank_name": bank_name,
                    "sources": rep["sources"],
                    **({"facts": cite} if cite else {}),
                },
                confidence=0.85,
                recommendation="Dừng chuyển tiền ngay; tài khoản nhận đã bị báo cáo liên quan tới lừa đảo.",
            ))
            checks.append(Check(
                target=display_stk,
                kind="bank_account",
                check="bank_account_reputation",
                status="hit",
                detail=rep.get("detail") or f"listed in: {', '.join(rep['sources'])}",
                evidence_ids=eids,
            ))
            continue

        if config.assistant.allow_web_search:
            queries = [f"{digits} lừa đảo", f"{digits} checkscam OR bóc phốt"]
            with ThreadPoolExecutor(max_workers=2) as pool:
                batches = list(pool.map(lambda q: web_search(q, config), queries))
            seen_urls: set[str] = set()
            hits: list[dict] = []
            for batch in batches:
                for r in batch:
                    text = f"{r.get('title', '')}\n{r.get('snippet', '')}"
                    if SCAM_WORDS.search(text) and mentions_number(text, digits):
                        key = r.get("url") or r.get("title") or ""
                        if key not in seen_urls:
                            seen_urls.add(key)
                            hits.append(r)
            if hits:
                findings.append(Finding(
                    id="INTEL_BANK_ACCOUNT_WEB_REPORT",
                    analyzer="threat_intel",
                    severity=Severity.MEDIUM,
                    title=f"Có trang web nhắc số tài khoản {display_stk} kèm cảnh báo lừa đảo",
                    description=(
                        f"Tìm thấy {len(hits)} kết quả web nhắc tới STK {digits} kèm từ khoá lừa đảo/cảnh báo. "
                        "Đây là lời kể chưa xác minh từ cộng đồng."
                    ),
                    evidence={
                        "account_number": digits,
                        "bank_name": bank_name,
                        "results": [{"title": r.get("title", ""), "url": defang(r.get("url", ""))} for r in hits[:3]],
                        **({"facts": cite} if cite else {}),
                    },
                    confidence=0.45,
                    recommendation="Đọc kỹ các bài tố cáo và chỉ giao dịch COD đồng kiểm hoặc gặp trực tiếp.",
                ))
                checks.append(Check(
                    target=display_stk,
                    kind="bank_account",
                    check="bank_account_reputation",
                    status="hit",
                    detail=f"{len(hits)} trang web nhắc kèm cảnh báo lừa đảo",
                    url=hits[0].get("url") or None,
                    evidence_ids=eids,
                ))
            else:
                checks.append(Check(
                    target=display_stk,
                    kind="bank_account",
                    check="bank_account_reputation",
                    status="no_match" if db_ok else "tool_error",
                    detail=None if db_ok else "lỗi tra cứu dữ liệu nội bộ",
                    evidence_ids=eids,
                ))
        else:
            checks.append(Check(
                target=display_stk,
                kind="bank_account",
                check="bank_account_reputation",
                status="no_match" if db_ok else "tool_error",
                detail="không có trong danh sách nội bộ (chưa tìm web)" if db_ok else "lỗi tra cứu dữ liệu nội bộ",
                evidence_ids=eids,
            ))

    return findings, checks
