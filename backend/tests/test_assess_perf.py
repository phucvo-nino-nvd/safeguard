from __future__ import annotations

import threading
import time
from types import SimpleNamespace


import phases.investigator.assessment as am
from phases.investigator.tools.risk_detection import payment
from common.config import Config
from common.schema import Fact, TransactionFacts
from common.store.main import SessionStore


def _fact(value: str, quote: str | None = None, source: str = "e1") -> Fact:
    return Fact(value=value, source=source, quote=quote or value)


def _setup_case(tmp_path, facts: TransactionFacts | None = None):
    cfg = Config()
    cfg.assistant.db_path = str(tmp_path / "sess.sqlite")
    cfg.assistant.allow_web_search = False
    store = SessionStore(cfg)
    store.connect()
    sid = store.create_session("test")["id"]
    store.add_attachment(sid, "e1", "chat.txt", "text", text="Bán ThinkPad T14 giá 5.200.000đ")
    if facts is not None:
        store.add_facts(sid, facts.model_dump_json())
    return cfg, store, sid


def test_assess_case_runs_lookups_in_parallel(tmp_path, monkeypatch):
    facts = TransactionFacts(
        product=_fact("ThinkPad T14"),
        asking_price=_fact("5.200.000đ"),
        asking_price_vnd=5_200_000,
        bank_account_number=_fact("190000008888"),
        based_on=["e1"],
    )
    cfg, store, sid = _setup_case(tmp_path, facts)
    try:
        started = {"bank": 0.0, "price": 0.0}
        barrier = threading.Barrier(2, timeout=1.0)

        def slow_bank(f, vq, c):
            started["bank"] = time.monotonic()
            barrier.wait()
            time.sleep(0.05)
            return [], []

        def slow_price(f, c):
            started["price"] = time.monotonic()
            barrier.wait()
            time.sleep(0.05)
            return [], []

        monkeypatch.setattr(payment, "_LIVE_LOOKUP_TIMEOUT", 2.0)
        monkeypatch.setattr(payment, "bank_account_reputation", slow_bank)
        monkeypatch.setattr(payment, "check_market_price", slow_price)

        t0 = time.monotonic()
        am.assess_case(store, sid, cfg)
        elapsed = time.monotonic() - t0
        assert started["bank"] > 0 and started["price"] > 0
        assert elapsed < 1.0
    finally:
        store.close()


def test_assess_case_times_out_slow_market_price_without_blocking(tmp_path, monkeypatch):
    facts = TransactionFacts(
        product=_fact("ThinkPad T14"),
        asking_price=_fact("5.200.000đ"),
        asking_price_vnd=5_200_000,
        bank_account_number=_fact("190000008888"),
        bank_name=_fact("Techcombank"),
        based_on=["e1"],
    )
    cfg, store, sid = _setup_case(tmp_path, facts)
    try:
        release = threading.Event()

        def fast_bank(f, vq, c):
            return [], []

        def hung_price(f, c):
            release.wait(timeout=2.0)
            return [], []

        monkeypatch.setattr(payment, "_LIVE_LOOKUP_TIMEOUT", 0.05)
        monkeypatch.setattr(payment, "bank_account_reputation", fast_bank)
        monkeypatch.setattr(payment, "check_market_price", hung_price)

        t0 = time.monotonic()
        res = am.assess_case(store, sid, cfg)
        elapsed = time.monotonic() - t0
        release.set()

        assert elapsed < 0.5
        price_checks = [c for c in res.checks if c.check == "market_price"]
        assert len(price_checks) == 1
        assert price_checks[0].target == "ThinkPad T14"
        assert price_checks[0].status == "tool_error"
        assert "quá thời gian chờ" in (price_checks[0].detail or "")
    finally:
        store.close()


def test_assess_case_times_out_slow_bank_lookup_emits_tool_error(tmp_path, monkeypatch):
    facts = TransactionFacts(
        product=_fact("ThinkPad T14"),
        asking_price=_fact("5.200.000đ"),
        asking_price_vnd=5_200_000,
        bank_account_number=_fact("190000008888"),
        bank_name=_fact("Techcombank"),
        based_on=["e1"],
    )
    cfg, store, sid = _setup_case(tmp_path, facts)
    try:
        release = threading.Event()

        def hung_bank(f, vq, c):
            release.wait(timeout=2.0)
            return [], []

        monkeypatch.setattr(payment, "_LIVE_LOOKUP_TIMEOUT", 0.05)
        monkeypatch.setattr(payment, "bank_account_reputation", hung_bank)
        monkeypatch.setattr(payment, "check_market_price", lambda f, c: ([], []))

        t0 = time.monotonic()
        res = am.assess_case(store, sid, cfg)
        elapsed = time.monotonic() - t0
        release.set()

        assert elapsed < 0.5
        bank_checks = [c for c in res.checks if c.check == "bank_account_reputation"]
        assert len(bank_checks) == 1
        assert bank_checks[0].target == "Techcombank · 190000008888"
        assert bank_checks[0].status == "tool_error"
        assert "quá thời gian chờ" in (bank_checks[0].detail or "")
    finally:
        store.close()


def test_format_client_error_diagnostics():
    import requests
    from common.llm import _format_client_error

    resp_404 = SimpleNamespace(
        status_code=404,
        text='{"error":{"message":"model not found"}}',
        json=lambda: {"error": {"message": "model not found"}},
    )
    err_404 = _format_client_error(requests.HTTPError("404", response=resp_404),
                                   backend="openrouter", model="m", timeout=60.0)
    assert err_404 == "HTTP 404 (HTTPError, openrouter/m): model not found"

    err_conn = _format_client_error(requests.ConnectionError("refused"), backend="openrouter", model="m", timeout=60.0)
    assert "ConnectionError" in err_conn and "openrouter" in err_conn

    err_timeout = _format_client_error(requests.Timeout("timed out"), backend="openrouter", model="m", timeout=45.0)
    assert "45s" in err_timeout and "openrouter/m" in err_timeout
