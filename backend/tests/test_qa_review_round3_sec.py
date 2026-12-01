"""Regression tests for Round 3 QA security, privacy, SSRF, cache, and explore fixes."""

from __future__ import annotations

import hashlib
import struct
import zlib
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from core import settings_store as S
from core.config import Config


def _mini_png(w: int = 8, h: int = 8) -> bytes:
    raw = b"".join(b"\x00" + b"\xff\xff\xff" * w for _ in range(h))
    chunk = lambda t, d: struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)  # noqa: E731
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(raw))
        + chunk(b"IEND", b"")
    )


# --------------------------------------------------------------------------- #
# P1-01: Negated COD quote (including clipped quote) must not yield LOW_RISK
# --------------------------------------------------------------------------- #
def test_p1_01_negated_cod_quote_not_low_risk(tmp_path):
    import assessor.main as am
    from assessor.schema import CaseVerdict
    from extractor.schema import Fact, TransactionFacts
    from store.main import SessionStore

    cfg = Config()
    cfg.assistant.db_path = str(tmp_path / "p1_01.sqlite")
    cfg.assistant.allow_network = False
    st = SessionStore(cfg)
    st.connect()
    try:
        sid = st.create_session()["id"]
        st.add_attachment(sid, "e1", "chat.txt", "text", text="Không nhận COD, chuyển khoản trước")
        facts = TransactionFacts(
            product=Fact(value="iPhone 14", source="e1", quote="iPhone 14"),
            asking_price=Fact(value="12tr", source="e1", quote="12tr"),
            asking_price_vnd=12_000_000,
            payment_method=Fact(value="COD", source="e1", quote="Không nhận COD"),
            seller_name=Fact(value="Minh", source="e1", quote="Minh"),
            based_on=["e1"],
        )
        st.add_facts(sid, ["e1"], facts.model_dump_json(), "m")
        assessed = am.assess_case(st, sid, cfg)
        assert assessed.verdict != CaseVerdict.LOW_RISK

        # Clipped quote "COD" inside negated evidence text "Không nhận COD"
        facts_clipped = TransactionFacts(
            product=Fact(value="iPhone 14", source="e1", quote="iPhone 14"),
            asking_price=Fact(value="12tr", source="e1", quote="12tr"),
            asking_price_vnd=12_000_000,
            payment_method=Fact(value="COD", source="e1", quote="COD"),
            seller_name=Fact(value="Minh", source="e1", quote="Minh"),
            based_on=["e1"],
        )
        st.add_facts(sid, ["e1"], facts_clipped.model_dump_json(), "m")
        assessed_clipped = am.assess_case(st, sid, cfg)
        assert assessed_clipped.verdict != CaseVerdict.LOW_RISK
    finally:
        st.close()


# --------------------------------------------------------------------------- #
# P1-02: Preserve attachment findings when stored artifact has empty data
# --------------------------------------------------------------------------- #
def test_p1_02_evidence_result_preserves_attachment_findings_when_bytes_missing(tmp_path):
    import assessor.main as am
    from assessor.schema import AnalysisResult
    from intake.schema import Attachment, EmailArtifact, SourceType
    from store import main as sm
    from store.main import SessionStore

    sm._cache.clear()
    cfg = Config()
    cfg.assistant.db_path = str(tmp_path / "p1_02.sqlite")
    cfg.threat_intel.db_path = str(tmp_path / "p1_02_intel.sqlite")
    cfg.assistant.allow_network = False

    art_with_bytes = EmailArtifact(
        artifact_id="eml_att1",
        source_format="eml",
        source_type=SourceType.EMAIL,
        body_text="Gửi bạn hóa đơn đính kèm",
        attachments=[
            Attachment(filename="sample.exe", content_type="application/octet-stream", size=5, data=b"MZ123"),
            Attachment(filename="empty.txt", content_type="text/plain", size=0, data=b""),
        ],
    )
    orig_result = am.analyze_artifact(art_with_bytes, cfg)
    assert any(
        f.id == "ATTACH_EXECUTABLE_EXTENSION" and f.analyzer == "attachment_analyzer"
        for f in orig_result.findings
    )
    assert any(
        f.id == "ATTACH_EMPTY_OR_TRUNCATED" and (f.evidence or {}).get("filename") == "empty.txt"
        for f in orig_result.findings
    )

    st = SessionStore(cfg)
    st.connect()
    try:
        sid = st.create_session()["id"]
        stripped_json = art_with_bytes.model_dump_json(exclude={"attachments": {"__all__": {"data"}}})
        st.add_attachment(
            sid,
            "eml_att1",
            "mail.eml",
            "eml",
            text="Gửi bạn hóa đơn đính kèm",
            artifact_json=stripped_json,
            result_json=orig_result.model_dump_json(),
        )
        sm._cache.clear()
        cfg_net = cfg.model_copy(deep=True)
        cfg_net.assistant.allow_network = True
        att_row = st.get_attachments(sid)[0]
        res = am._evidence_result(st, sid, att_row, cfg_net)
        assert res is not None
        assert any(
            f.id == "ATTACH_EXECUTABLE_EXTENSION" and f.analyzer == "attachment_analyzer"
            for f in res.findings
        )
        assert any(
            f.id == "ATTACH_EMPTY_OR_TRUNCATED" and (f.evidence or {}).get("filename") == "empty.txt"
            for f in res.findings
        )
        assert not any(
            f.id == "ATTACH_EMPTY_OR_TRUNCATED" and (f.evidence or {}).get("filename") == "sample.exe"
            for f in res.findings
        )
        assert res.score > 20

        persisted_raw = st.get_result_json(sid, "eml_att1")
        assert persisted_raw is not None
        persisted = AnalysisResult.model_validate_json(persisted_raw)
        assert any(
            f.id == "ATTACH_EXECUTABLE_EXTENSION" and f.analyzer == "attachment_analyzer"
            for f in persisted.findings
        )
    finally:
        sm._cache.clear()
        st.close()


# --------------------------------------------------------------------------- #
# P1-03 & P2-26: _case_basis detects set_evidence & result races; warm hit skips extra reads
# --------------------------------------------------------------------------- #
def test_p1_03_case_basis_detects_in_place_set_evidence(tmp_path, monkeypatch):
    import assessor.main as am
    from assessor.schema import AnalysisResult, CaseAssessment, CaseVerdict, Verdict
    from store import main as sm
    from store.main import SessionStore

    cfg = Config()
    cfg.assistant.db_path = str(tmp_path / "p1_03.sqlite")
    cfg.threat_intel.db_path = str(tmp_path / "p1_03_intel.sqlite")
    cfg.assistant.allow_network = False
    st = SessionStore(cfg)
    st.connect()
    try:
        sid = st.create_session()["id"]
        st.add_attachment(sid, "u1", "https://shop.vn", "url", text="https://shop.vn", artifact_json='{"urls":[]}')
        am._ERR_CASE_CACHE.clear()

        def mutating_assess(store, session_id, c):
            store.set_evidence(
                session_id,
                "u1",
                "https://shop.vn\nNội dung mới tải về",
                '{"urls":[],"body_text":"Nội dung mới tải về"}',
            )
            return CaseAssessment(
                session_id=session_id,
                verdict=CaseVerdict.VERIFICATION_REQUIRED,
                score=0.0,
                summary="test",
            )

        monkeypatch.setattr(am, "assess_case", mutating_assess)
        am.case_json(st, sid, cfg)
        assert st.get_assessment(sid) is None

        # P1-03 result-only race: set_result_json during assess_case blocks stale persistence
        sid_r = st.create_session()["id"]
        sm._cache.clear()
        init_res = AnalysisResult(artifact_ref="r1", score=1.0, verdict=Verdict.BENIGN)
        st.add_attachment(
            sid_r,
            "r1",
            "r.txt",
            "text",
            text="Xin chào bạn",
            artifact_json='{"artifact_id":"r1","source_type":"chat","body_text":"Xin chào bạn"}',
            result_json=init_res.model_dump_json(),
        )
        orig_assess = am.assess_case
        monkeypatch.undo()

        def result_racing_assess(store, session_id, c):
            out = orig_assess(store, session_id, c)
            raced = AnalysisResult(artifact_ref="r1", score=88.0, verdict=Verdict.LIKELY_PHISHING)
            store.set_result_json(session_id, "r1", raced.model_dump_json())
            return out

        monkeypatch.setattr(am, "assess_case", result_racing_assess)
        am.case_json(st, sid_r, cfg)
        assert st.get_assessment(sid_r) is None

        # Clean run persists, and warm cache hit executes zero get_artifact_json calls (P2-26)
        monkeypatch.undo()
        am.case_json(st, sid_r, cfg)
        assert st.get_assessment(sid_r) is not None

        art_calls = []
        orig_get_art = st.get_artifact_json
        monkeypatch.setattr(st, "get_artifact_json", lambda s, a: art_calls.append(a) or orig_get_art(s, a))
        am.case_json(st, sid_r, cfg)
        assert art_calls == []
    finally:
        am._ERR_CASE_CACHE.clear()
        sm._cache.clear()
        st.close()


# --------------------------------------------------------------------------- #
# P1-04 & P1-05: _web_fetch_allowed, SSRF policy denial, _jina_raw, trust_env
# --------------------------------------------------------------------------- #
def test_p1_04_web_fetch_gates_analyzer_and_explore_endpoint(tmp_path, monkeypatch):
    from api.main import app
    from detectors.analyzers import web_live as wl
    from intake.main import ingest_url
    from store.main import SessionStore

    calls = []
    for probe in ("_dns_findings", "_rdap_findings", "_crtsh_findings", "_tls_findings", "_fetch_findings"):
        monkeypatch.setattr(
            wl.WebLiveAnalyzer,
            probe,
            lambda self, *a, p=probe, **k: calls.append(p) or [],
        )

    cfg = Config()
    cfg.web_live.allow_network = True
    cfg.assistant.allow_network = True
    cfg.assistant.allow_web_fetch = False
    wl.WebLiveAnalyzer().analyze(ingest_url("https://example.com/"), cfg)
    assert "_fetch_findings" not in calls

    calls.clear()
    cfg.assistant.allow_web_fetch = True
    cfg.web_live.enable_fetch = False
    wl.WebLiveAnalyzer().analyze(ingest_url("https://example.com/"), cfg)
    assert "_fetch_findings" not in calls

    # Offline master switch: assistant.allow_network=False cannot be bypassed by web_live.allow_network=True
    calls.clear()
    cfg_master_off = Config()
    cfg_master_off.assistant.allow_network = False
    cfg_master_off.web_live.allow_network = True
    cfg_master_off.assistant.allow_web_fetch = True
    cfg_master_off.web_live.enable_fetch = True
    assert wl._web_fetch_allowed(cfg_master_off) is False
    off_findings = wl.WebLiveAnalyzer().analyze(ingest_url("https://example.com/"), cfg_master_off)
    assert [f.id for f in off_findings] == ["WEB_LIVE_SKIPPED"]
    assert calls == []
    assert wl.read_page("https://example.com/", cfg_master_off) is None

    # POST /cases/{sid}/explore respects _web_fetch_allowed
    import assessor.main as am
    cfg_exp = Config()
    cfg_exp.assistant.db_path = str(tmp_path / "p1_04.sqlite")
    st = SessionStore(cfg_exp)
    st.connect()
    sid = st.create_session()["id"]
    st.close()

    cfg_exp.web_live.allow_network = True
    cfg_exp.assistant.allow_web_fetch = False
    monkeypatch.setattr(am.settings_store, "effective", lambda: cfg_exp)
    client = TestClient(app)
    assert client.post(f"/cases/{sid}/explore").status_code == 409


def test_p1_05_policy_denied_skips_jina_and_trust_env_disabled(monkeypatch):
    from detectors.analyzers import web_live as wl

    cfg = Config()
    cfg.assistant.allow_network = True
    cfg.assistant.allow_web_fetch = True
    cfg.web_live.enable_fetch = True

    orig_jina = wl._jina_raw
    jina_calls = []
    monkeypatch.setattr(wl, "_jina_raw", lambda href, c: jina_calls.append(href) or "Markdown Content:\nshould not happen")
    for bad in (
        "http://127.0.0.1/secret",
        "http://169.254.169.254/latest/meta-data/",
        "file:///etc/passwd",
        "https://user:pass@evil.com/",
        "https://evil.com:8080/admin",
        "https://evil.com/a\\b",
    ):
        assert wl.read_page(bad, cfg) is None, bad
    assert jina_calls == []

    # _jina_raw direct validation blocks bad URLs before _safe_resolve / http_get
    monkeypatch.setattr(wl, "_jina_raw", orig_jina)
    resolve_calls = []
    http_calls = []
    monkeypatch.setattr(wl.WebLiveAnalyzer, "_safe_resolve", lambda self, h: resolve_calls.append(h) or ["8.8.8.8"])
    monkeypatch.setattr(wl, "http_get", lambda *a, **kw: http_calls.append(a[0]))
    for bad in (
        "file:///etc/passwd",
        "https://user:pass@evil.com/",
        "https://evil.com:8080/",
        "https://evil.com/a\\b",
        "",
    ):
        assert wl._jina_raw(bad, cfg) is None, bad
    assert resolve_calls == []
    assert http_calls == []

    # _safe_fetch_bytes sets trust_env = False on ephemeral Session
    monkeypatch.setattr(wl, "http_get", wl._ORIG_HTTP_GET)
    seen_trust_env = []

    class FakeResp:
        status_code = 200
        is_redirect = False
        headers = {}
        raw = None

        def iter_content(self, chunk_size=16384):
            yield b"<html>ok</html>"

        def close(self):
            pass

    class FakeSession:
        def __init__(self):
            self.trust_env = True

        def get(self, *a, **kw):
            seen_trust_env.append(self.trust_env)
            return FakeResp()

        def close(self):
            pass

    monkeypatch.setattr(wl.requests, "Session", FakeSession)
    _final, body, err = wl.WebLiveAnalyzer()._safe_fetch_bytes("https://public.example/page", cfg.web_live)
    assert err is None and body == b"<html>ok</html>"
    assert seen_trust_env == [False]


# --------------------------------------------------------------------------- #
# P1-08: _ollama_vision_ocr & local_when_offline loopback enforcement
# --------------------------------------------------------------------------- #
def test_p1_08_vision_ocr_privacy_and_local_when_offline(monkeypatch):
    from intake import main as im

    raw = _mini_png()
    posted = []
    monkeypatch.setattr(
        im,
        "http_post",
        lambda *a, **kw: posted.append(a[0])
        or SimpleNamespace(raise_for_status=lambda: None, json=lambda: {"message": {"content": "STK 123456"}}),
    )

    # allow_vision=False blocks _ollama_vision_ocr
    cfg = Config()
    cfg.assistant.backend = "ollama"
    cfg.assistant.vision_model = "qwen3.5:4b"
    cfg.assistant.base_url = "http://localhost:11434"
    cfg.assistant.allow_network = True
    cfg.assistant.allow_vision = False
    assert im._ollama_vision_ocr(raw, cfg) is None

    # allow_network=False + non-loopback base_url blocks _ollama_vision_ocr
    cfg.assistant.allow_vision = True
    cfg.assistant.allow_network = False
    cfg.assistant.base_url = "https://ollama.remote.example:11434"
    assert im._ollama_vision_ocr(raw, cfg) is None
    assert posted == []

    # allow_network=False + loopback IP allows _ollama_vision_ocr
    cfg.assistant.base_url = "http://127.0.0.1:11434"
    assert im._ollama_vision_ocr(raw, cfg) == "STK 123456"
    assert len(posted) == 1

    # is_loopback_url checks
    assert S.is_loopback_url("http://localhost:11434") is True
    assert S.is_loopback_url("http://127.0.0.1:11434") is True
    assert S.is_loopback_url("http://[::1]:11434") is True
    assert S.is_loopback_url("https://remote.example:11434") is False
    assert S.is_loopback_url("") is False

    # local_when_offline clears non-loopback base_url even when backend is already ollama
    cfg_ol = Config()
    cfg_ol.assistant.allow_network = False
    cfg_ol.assistant.backend = "ollama"
    cfg_ol.assistant.base_url = "https://remote-ollama.example:11434"
    offline_ol = S.local_when_offline(cfg_ol)
    assert offline_ol.assistant.base_url == ""

    cfg_local = Config()
    cfg_local.assistant.allow_network = False
    cfg_local.assistant.backend = "openrouter"
    cfg_local.assistant.base_url = "http://localhost:11434"
    offline_local = S.local_when_offline(cfg_local)
    assert offline_local.assistant.backend == "ollama"
    assert offline_local.assistant.base_url == "http://localhost:11434"


# --------------------------------------------------------------------------- #
# P2-05: Expired all-not_checked exploration bypasses cached assessment
# --------------------------------------------------------------------------- #
def test_p2_05_expired_not_checked_exploration_bypasses_cache(tmp_path, monkeypatch):
    import json
    import assessor.main as am
    from assessor.schema import CaseAssessment, CaseVerdict
    from store.main import SessionStore

    cfg = Config()
    cfg.assistant.db_path = str(tmp_path / "p2_05.sqlite")
    cfg.threat_intel.db_path = str(tmp_path / "p2_05_intel.sqlite")
    st = SessionStore(cfg)
    st.connect()
    try:
        sid = st.create_session()["id"]
        st.add_attachment(sid, "e1", "u.txt", "url", text="https://shop.vn")
        nodes = [{"kind": "url", "value": "https://shop.vn", "depth": 0, "root": "e1", "status": "not_checked"}]
        st.set_exploration(sid, "e1", nodes)

        runs = 0

        def fake_assess(store, session_id, c):
            nonlocal runs
            runs += 1
            return CaseAssessment(
                session_id=session_id,
                verdict=CaseVerdict.VERIFICATION_REQUIRED,
                score=0.0,
                summary="test",
            )

        monkeypatch.setattr(am, "assess_case", fake_assess)
        am._ERR_CASE_CACHE.clear()

        # Fresh all-not_checked exploration -> transient cache only, NOT persisted in SQLite
        am.case_json(st, sid, cfg)
        am.case_json(st, sid, cfg)
        assert runs == 1
        assert st.get_assessment(sid) is None

        # Expire the exploration (> 90s old) -> salt changes (:ef1 -> :ef0), cache bypassed
        old_iso = (datetime.now(timezone.utc) - timedelta(seconds=120)).strftime("%Y-%m-%dT%H:%M:%SZ")
        st.connect().execute("UPDATE explorations SET created = ? WHERE session_id = ?", (old_iso, sid))
        st.connect().commit()

        am.case_json(st, sid, cfg)
        assert runs == 2
        assert st.get_assessment(sid) is not None
    finally:
        am._ERR_CASE_CACHE.clear()
        st.close()


# --------------------------------------------------------------------------- #
# P2-09: _mentions_account clause-scoped self-warning check
# --------------------------------------------------------------------------- #
def test_p2_09_mentions_account_multi_clause():
    import assessor.main as am

    assert am._mentions_account("Cảnh báo giả mạo. STK 12345678 lừa đảo.", "12345678") is True
    assert am._mentions_account("Bóc phốt shop này. STK 12345678.", "12345678") is True
    assert am._mentions_account("Shop cảnh báo giả mạo chính chủ chỉ dùng STK 12345678", "12345678") is False
    assert am._mentions_account("Cảnh báo giả mạo. STK 12345678 là số duy nhất.", "12345678") is False


# --------------------------------------------------------------------------- #
# P2-20: _review malformed LLM output & _probe_url resilience
# --------------------------------------------------------------------------- #
def test_p2_20_explore_malformed_review_and_probe_url_resilience(monkeypatch):
    from assessor import explore as E
    from detectors.analyzers import web_live as wl
    import investigator.client as client_mod

    def make_fake_client(payload: str):
        class FakeClient:
            def available(self):
                return True

            def chat(self, messages, **kw):
                self.last_user = messages[1]["content"]
                return SimpleNamespace(error=None, content=payload)

        return FakeClient()

    # List category -> returns None cleanly (no TypeError)
    fc1 = make_fake_client('{"category":["shop"],"summary":"ok","red_flags":[],"complaints":0,"one_star":[],"risk":"low"}')
    monkeypatch.setattr(client_mod, "make_client", lambda cfg: fc1)
    assert E._review("https://shop.vn/\r\n<bad>", "Nội dung trang", Config()) is None
    assert "\r" not in fc1.last_user.splitlines()[0] and "<bad>" not in fc1.last_user.splitlines()[0]

    # Non-list red_flags & NaN/Inf complaints -> handled cleanly
    fc2 = make_fake_client('{"category":"shop","summary":"Shop bán hàng","red_flags":"not_a_list","complaints":NaN,"one_star":[],"risk":"low"}')
    monkeypatch.setattr(client_mod, "make_client", lambda cfg: fc2)
    out2 = E._review("https://shop.vn/", "Nội dung trang", Config())
    assert out2 is not None
    assert out2["red_flags"] == []
    assert out2["complaints"] == 0

    fc3 = make_fake_client('{"category":"shop","summary":"Shop bán hàng","red_flags":123,"complaints":Infinity,"one_star":[],"risk":"low"}')
    monkeypatch.setattr(client_mod, "make_client", lambda cfg: fc3)
    out3 = E._review("https://shop.vn/", "Nội dung trang", Config())
    assert out3 is not None
    assert out3["red_flags"] == []
    assert out3["complaints"] == 0

    # List-valued risk -> normalized to "low", huge complaints -> clamped to 100_000, user_content <= MAX_REVIEW_CHARS
    fc4 = make_fake_client('{"category":"shop","summary":"Shop bán hàng","red_flags":[],"complaints":999999999999,"one_star":[],"risk":["high"]}')
    monkeypatch.setattr(client_mod, "make_client", lambda cfg: fc4)
    out4 = E._review("https://shop.vn/" + ("q" * 600), "x" * (E.MAX_REVIEW_CHARS + 5000), Config())
    assert out4 is not None
    assert out4["risk"] == "low"
    assert out4["complaints"] == 100_000
    assert len(fc4.last_user) <= E.MAX_REVIEW_CHARS

    # _probe_url survives _review raising an exception and keeps static findings
    monkeypatch.setattr(
        wl,
        "read_page",
        lambda url, cfg: {
            "url": url,
            "text": "Chuyển khoản đặt cọc ngay kẻo mất, không cho kiểm tra hàng",
            "links": ["https://other.example/pay"],
            "images": [],
        },
    )
    monkeypatch.setattr(E, "_review", lambda url, text, cfg: (_ for _ in ()).throw(RuntimeError("llm boom")))
    cfg_off = Config()
    cfg_off.assistant.allow_network = False
    node_out, children = E._probe_url("https://shop.vn/deal", cfg_off)
    assert node_out["review"] is None
    assert node_out["status"] in ("ok", "hit")
    assert node_out["score"] >= 0
    assert ("url", "https://other.example/pay") in children
