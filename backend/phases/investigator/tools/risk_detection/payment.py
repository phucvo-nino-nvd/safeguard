from __future__ import annotations

import re
import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
from typing import Optional

from common.config import Config
from common.schema import Check, Finding, TransactionFacts
from common.tools.market_price import check_market_price
from common.tools.bank_account import bank_account_reputation

_LIVE_LOOKUP_TIMEOUT = 8.0


def _timeout_bank_checks(facts: Optional[TransactionFacts], vietqrs: list[dict]) -> list[Check]:
    accounts: dict[str, Optional[str]] = {}
    if facts and facts.bank_account_number:
        digits = re.sub(r"\D", "", facts.bank_account_number.value or "")
        if len(digits) >= 6:
            accounts[digits] = facts.bank_name.value if facts.bank_name else None
    for q in vietqrs:
        digits = re.sub(r"\D", "", str(q.get("account_number") or ""))
        if len(digits) >= 6:
            bname = q.get("bank_name") or q.get("bank_bin")
            if digits not in accounts:
                accounts[digits] = bname
            elif bname and not accounts[digits]:
                accounts[digits] = bname
    return [
        Check(
            target=f"{bank_name} · {digits}" if bank_name else digits,
            kind="bank_account",
            check="bank_account_reputation",
            status="tool_error",
            detail="quá thời gian chờ (8s)",
        )
        for digits, bank_name in accounts.items()
    ]


def lookup_payment_and_price(facts: Optional[TransactionFacts], vietqrs: list[dict],
                             config: Config) -> tuple[list[Finding], list[Check], list[Check]]:
    """Run both checks under one deadline for explicit full assessments."""
    pool = ThreadPoolExecutor(max_workers=2)
    try:
        deadline = time.monotonic() + _LIVE_LOOKUP_TIMEOUT
        fut_bank = pool.submit(bank_account_reputation, facts, vietqrs, config)
        fut_price = pool.submit(check_market_price, facts, config)
        try:
            bank_findings, bank_checks = fut_bank.result(timeout=max(0.01, deadline - time.monotonic()))
        except FuturesTimeoutError:
            bank_findings = []
            bank_checks = _timeout_bank_checks(facts, vietqrs)
        try:
            price_findings, price_checks = fut_price.result(timeout=max(0.01, deadline - time.monotonic()))
        except FuturesTimeoutError:
            price_findings = []
            price_checks = (
                [Check(
                    target=facts.product.value,
                    kind="product",
                    check="market_price",
                    status="tool_error",
                    detail="quá thời gian chờ (8s)",
                )]
                if facts and facts.product and facts.asking_price_vnd
                else []
            )
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    return bank_findings + price_findings, bank_checks, price_checks
