"""Regression tests for QA polish fixes (P0, P1, P2) on fix/qa-polish-main."""

from __future__ import annotations

import hashlib
import struct
import zlib
from contextlib import contextmanager
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from core import settings_store as S
from core.config import Config, load_config


def _mini_png(w: int = 8, h: int = 8) -> bytes:
    raw = b"".join(b"\x00" + b"\xff\xff\xff" * w for _ in range(h))
    chunk = lambda t, d: struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)  # noqa: E731
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(raw))
        + chunk(b"IEND", b"")
    )


@contextmanager
def _temp_settings(tmp_path, name: str = "qa", **assistant_overrides):
    a = S.CONFIG.assistant
    t = S.CONFIG.threat_intel
    orig_a = {
        "db_path": a.db_path,
        "settings_path": a.settings_path,
        "allow_network": a.allow_network,
        "allow_cloud_ocr": a.allow_cloud_ocr,
        "backend": a.backend,
    }
    orig_web_net = S.CONFIG.web_live.allow_network
    orig_intel_db = t.db_path

    a.db_path = str(tmp_path / f"{name}.sqlite")
    a.settings_path = str(tmp_path / f"{name}_settings.json")
    t.db_path = str(tmp_path / f"{name}_intel.sqlite")
    for k, v in assistant_overrides.items():
        if k == "web_live_allow_network":
            S.CONFIG.web_live.allow_network = v
        else:
            setattr(a, k, v)
    S.reload()
    try:
        yield S.effective()
    finally:
        for k, v in orig_a.items():
            setattr(a, k, v)
        S.CONFIG.web_live.allow_network = orig_web_net
        t.db_path = orig_intel_db
        S.reload()


# --------------------------------------------------------------------------- #
# 1. /feeds/report demo lock & intel_version / bump_intel_version
# --------------------------------------------------------------------------- #
def test_feeds_report_demo_lock_and_intel_version(tmp_path, monkeypatch):
    from api.main import app
    from common.runtime import bump_intel_version, intel_version

    missing = tmp_path / "missing_intel.sqlite"
    v0 = intel_version(missing)
    assert v0.endswith(":0:0")
    bump_intel_version()
    v1 = intel_version(missing)
    assert v1 != v0 and v1.endswith(":0:0")

    monkeypatch.setenv("DEMO_LOCK_GLOBAL_SETTINGS", "true")
    with _temp_settings(tmp_path, "feeds_lock"):
        client = TestClient(app)
        r_locked = client.post("/feeds/report", json={"kind": "phone", "value": "0901234567"})
        assert r_locked.status_code == 403

    monkeypatch.delenv("DEMO_LOCK_GLOBAL_SETTINGS", raising=False)
    with _temp_settings(tmp_path, "feeds_open") as cfg:
        client = TestClient(app)
        before = intel_version(cfg.threat_intel.db_path)
        r_ok = client.post("/feeds/report", json={"kind": "phone", "value": "0901234567"})
        assert r_ok.status_code == 200
        assert r_ok.json()["status"] == "saved"
        after = intel_version(cfg.threat_intel.db_path)
        assert after != before


# --------------------------------------------------------------------------- #
# 2. _RATE_LIMIT_RE coverage & warm_cases limit
# --------------------------------------------------------------------------- #
def test_rate_limit_regex_and_warm_cases_limit(monkeypatch):
    import api.main as api

    rx = api._RATE_LIMIT_RE
    for path in (
        "/demo/seed/thinkpad_trap",
        "/assistant/sessions",
        "/assistant/session/abc",
        "/cases/abc/evidence",
        "/cases/abc/evidence/art1/product",
        "/cases/abc/explore",
        "/scan/url",
        "/scan/image",
        "/extract",
        "/assistant/chat",
        "/analyze",
    ):
        assert rx.match(path), f"expected rate-limit match for {path}"
    for path in ("/healthz", "/assess/abc", "/cases/abc/evidence/art1/other"):
        assert not rx.match(path), f"unexpected rate-limit match for {path}"

    monkeypatch.setenv("WARM_CASES_LIMIT", "2")
    warmed: list[str] = []

    class FakeSt:
        def list_sessions(self):
            return [{"id": f"s{i}"} for i in range(5)]

        def close(self):
            warmed.append("closed")

    monkeypatch.setattr(api.store, "open_session_store", lambda: FakeSt())
    monkeypatch.setattr(api, "case_json", lambda st, sid, cfg: warmed.append(sid))
    api.warm_cases()
    assert warmed == ["s0", "s1", "closed"]


# --------------------------------------------------------------------------- #
# 3. Explore fixes: MAX_REVIEW_CHARS, _review extract_model, _probe_image, _label, explore_case
# --------------------------------------------------------------------------- #
def test_explore_review_uses_extract_model_and_caps_chars(monkeypatch):
    from assessor import explore as E
    import investigator.client as client_mod

    assert E.MAX_REVIEW_CHARS == 40_000

    seen: dict[str, object] = {}

    class FakeClient:
        def available(self):
            return True

        def chat(self, messages, **kw):
            seen["msg_len"] = len(messages[1]["content"])
            return SimpleNamespace(
                error=None,
                content='{"category":"shop","summary":"Shop điện thoại","red_flags":[],"complaints":0,"one_star":[],"risk":"low"}',
            )

    def fake_make_client(cfg):
        seen["model"] = cfg.assistant.model
        return FakeClient()

    monkeypatch.setattr(client_mod, "make_client", fake_make_client)

    cfg = Config()
    cfg.assistant.backend = "openrouter"
    cfg.assistant.model = "openai/gpt-oss-120b"
    cfg.assistant.extract_model = "google/gemini-2.5-flash"

    out = E._review("https://shop.vn", "a" * 60_000, cfg)
    assert out is not None and out["category"] == "shop"
    assert seen["model"] == "google/gemini-2.5-flash"
    assert cfg.assistant.model == "openai/gpt-oss-120b"
    assert seen["msg_len"] <= 40_000 + 30


def test_explore_probe_image_fallback_vision_flags_and_label(monkeypatch):
    from assessor import explore as E
    from detectors import live_intel, vision_inspect
    from detectors.analyzers.web_live import WebLiveAnalyzer
    from intake import main as intake_main

    raw = _mini_png()
    monkeypatch.setattr(WebLiveAnalyzer, "_safe_fetch_bytes", lambda self, url, cfg: (url, raw, None))

    def raise_no_ocr(*a, **kw):
        raise RuntimeError("no OCR installed")

    monkeypatch.setattr(intake_main, "ingest_image", raise_no_ocr)

    called = {"rev": 0, "vis": 0}
    monkeypatch.setattr(
        live_intel,
        "reverse_image",
        lambda b, s: called.__setitem__("rev", called["rev"] + 1) or ("no_match", "clean", []),
    )
    monkeypatch.setattr(
        vision_inspect,
        "inspect_product_image",
        lambda b, s, c: called.__setitem__("vis", called["vis"] + 1)
        or {"status": "ok", "authenticity_flags": ["ảnh chụp lại màn hình", "watermark shop khác"]},
    )

    cfg_off = Config()
    cfg_off.assistant.allow_network = False
    out_off, _ = E._probe_image("https://shop.vn/p.png", cfg_off)
    assert out_off["status"] == "not_checked"
    assert called == {"rev": 0, "vis": 0}

    cfg_on = Config()
    cfg_on.assistant.allow_network = True
    out_on, _ = E._probe_image("https://shop.vn/p.png", cfg_on)
    assert called == {"rev": 1, "vis": 1}
    assert out_on["status"] == "hit"
    lbl = E._label(out_on)
    assert "AI Vision:" in lbl and "ảnh chụp lại màn hình" in lbl


def test_explore_case_skips_persisting_all_error_or_not_checked(monkeypatch):
    from datetime import datetime, timedelta, timezone
    from assessor import explore as E

    class FakeStore:
        def __init__(self, basis="e1"):
            self.saved = None
            self.basis = basis

        def get_attachments(self, sid):
            return [{"artifact_id": x} for x in self.basis.split(",") if x]

        def get_artifact_json(self, sid, aid):
            return '{"urls": [{"href": "https://shop.vn"}]}'

        def set_exploration(self, sid, based_on, nodes):
            self.saved = (based_on, nodes)

    monkeypatch.setattr(E, "_probe", lambda n, c: ({"status": "tool_error", "detail": "Timeout"}, []))
    st_err = FakeStore()
    nodes = E.explore_case(st_err, "s1", Config())
    assert len(nodes) == 1 and nodes[0]["status"] == "tool_error"
    assert st_err.saved is not None and st_err.saved[0] == "e1"

    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    old_iso = (datetime.now(timezone.utc) - timedelta(seconds=95)).strftime("%Y-%m-%dT%H:%M:%SZ")
    assert E.is_exploration_fresh({"based_on": "e1", "nodes": nodes, "created": now_iso}, "e1") is True
    assert E.is_exploration_fresh({"based_on": "e1", "nodes": nodes, "created": old_iso}, "e1") is False

    st_stale = FakeStore()

    def mutate_basis(n, c):
        st_stale.basis = "e1,e2"
        return {"status": "ok", "score": 0.0, "signs": []}, []

    monkeypatch.setattr(E, "_probe", mutate_basis)
    E.explore_case(st_stale, "s1", Config())
    assert st_stale.saved is None

    monkeypatch.setattr(E, "_probe", lambda n, c: ({"status": "ok", "score": 0.0, "signs": []}, []))
    st_ok = FakeStore()
    E.explore_case(st_ok, "s1", Config())
    assert st_ok.saved is not None


# --------------------------------------------------------------------------- #
# 4. POST /cases/{sid}/explore offline 409
# --------------------------------------------------------------------------- #
def test_explore_endpoint_returns_409_when_network_off(tmp_path):
    from api.main import app

    with _temp_settings(tmp_path, "exp409", allow_network=False, web_live_allow_network=False):
        client = TestClient(app)
        sid = client.post("/assistant/sessions").json()["id"]
        resp = client.post(f"/cases/{sid}/explore")
        assert resp.status_code == 409


# --------------------------------------------------------------------------- #
# 5. case_json skips tool_error & invalidates via bump_intel_version
# --------------------------------------------------------------------------- #
def test_case_json_skips_tool_error_and_invalidates_on_intel_bump(tmp_path, monkeypatch):
    import assessor.main as am
    from assessor.schema import CaseAssessment, CaseVerdict, Check
    from common.runtime import bump_intel_version
    from store.main import SessionStore

    cfg = Config()
    cfg.assistant.db_path = str(tmp_path / "s.sqlite")
    cfg.threat_intel.db_path = str(tmp_path / "intel.sqlite")
    st = SessionStore(cfg)
    st.connect()
    try:
        sid = st.create_session()["id"]
        runs = 0
        emit_error = True

        def fake_assess(store, session_id, c):
            nonlocal runs
            runs += 1
            checks = [Check(target="x.vn", kind="domain", check="domain_age",
                            status="tool_error" if emit_error else "no_match")]
            return CaseAssessment(
                session_id=session_id,
                verdict=CaseVerdict.VERIFICATION_REQUIRED,
                score=0.0,
                summary="test",
                checks=checks,
            )

        monkeypatch.setattr(am, "assess_case", fake_assess)
        am._ERR_CASE_CACHE.clear()
        am.case_json(st, sid, cfg)
        am.case_json(st, sid, cfg)
        assert runs == 1  # cached transiently in _ERR_CASE_CACHE
        assert st.get_assessment(sid) is None  # tool_error was not persisted in SQLite

        am._ERR_CASE_CACHE.clear()
        am.case_json(st, sid, cfg)
        assert runs == 2
        assert st.get_assessment(sid) is None

        am._ERR_CASE_CACHE.clear()
        emit_error = False
        am.case_json(st, sid, cfg)
        am.case_json(st, sid, cfg)
        assert runs == 3  # clean assessment persisted & cached

        bump_intel_version()
        am.case_json(st, sid, cfg)
        assert runs == 4  # invalidated by bump_intel_version
    finally:
        st.close()


# --------------------------------------------------------------------------- #
# 6. confirm_product missing file 404 & session-scoped _cache & stale not_checked
# --------------------------------------------------------------------------- #
def test_session_scoped_cache_and_confirm_product_missing_file_404(tmp_path):
    from api.main import app
    import assessor.main as am
    from assessor.schema import AnalysisResult, Verdict
    from intake.schema import EmailArtifact, SourceType
    from store import main as sm

    sm._cache.clear()
    art = EmailArtifact(artifact_id="shared1", source_format="image", source_type=SourceType.CHAT, body_text="")
    r1 = AnalysisResult(artifact_ref="shared1", score=10.0, verdict=Verdict.BENIGN)
    r2 = AnalysisResult(artifact_ref="shared1", score=80.0, verdict=Verdict.LIKELY_PHISHING)

    sm.remember(art, r1, "sess_a")
    sm.remember(art, r2, "sess_b")
    assert sm.get_artifact("shared1", "sess_a")[1].score == 10.0
    assert sm.get_artifact("shared1", "sess_b")[1].score == 80.0
    assert sm.get_artifact("shared1")[1].score == 80.0  # most recent match

    with _temp_settings(tmp_path, "missing_img", allow_network=True):
        st = sm.open_session_store()
        try:
            sid = st.create_session()["id"]
            missing_file = tmp_path / "gone.img"
            st.add_attachment(
                sid,
                "art_missing",
                "p.png",
                "image",
                bytes_ref=str(missing_file),
                artifact_json=art.model_dump_json(),
            )
        finally:
            st.close()

        client = TestClient(app)
        resp = client.post(f"/cases/{sid}/evidence/art_missing/product")
        assert resp.status_code == 404

    # _evidence_result marks cached hit stale when network turns on and an analyzer was not_checked
    cfg = Config()
    cfg.assistant.db_path = str(tmp_path / "ev_stale.sqlite")
    cfg.assistant.allow_network = True
    st2 = sm.SessionStore(cfg)
    st2.connect()
    try:
        sid2 = st2.create_session()["id"]
        ev_art = EmailArtifact(artifact_id="ev_nc", source_type=SourceType.CHAT, body_text="Cọc 500k")
        stale_res = AnalysisResult(
            artifact_ref="ev_nc",
            score=5.0,
            verdict=Verdict.BENIGN,
            analyzer_status={"web_live": "not_checked"},
        )
        st2.add_attachment(sid2, "ev_nc", "chat.txt", "text", text="Cọc 500k", artifact_json=ev_art.model_dump_json())
        sm.remember(ev_art, stale_res, sid2)
        recomputed = am._evidence_result(st2, sid2, st2.get_attachments(sid2)[0], cfg)
        assert recomputed is not None and recomputed.analyzer_status.get("web_live") != "not_checked"
    finally:
        st2.close()


# --------------------------------------------------------------------------- #
# 7. _run_ocr local fallback does not block Datalab
# --------------------------------------------------------------------------- #
def test_run_ocr_local_fallback_does_not_block_datalab(tmp_path, monkeypatch):
    from intake import main as intake_main
    from intake.schema import OcrToken

    cfg = load_config()
    cfg.assistant.db_path = str(tmp_path / "ocr_split.sqlite")
    cfg.assistant.allow_network = False
    cfg.assistant.allow_cloud_ocr = False

    raw = _mini_png()
    sha = hashlib.sha256(raw).hexdigest()

    monkeypatch.setattr(intake_main, "_image_size", lambda img, b: (100, 100))
    monkeypatch.setattr(
        intake_main,
        "_rapidocr_tokens",
        lambda b, s: ([OcrToken(text="local text", bbox=(1, 1, 20, 10), conf=0.8)], 0.8),
    )

    local_res = intake_main._run_ocr(raw, cfg, "light", raw, sha256=sha)
    assert local_res.engine == "rapidocr"

    # Now enable cloud OCR + Datalab: local cache must NOT shadow Datalab
    cfg.assistant.allow_network = True
    cfg.assistant.allow_cloud_ocr = True
    monkeypatch.setenv("DATALAB_API_KEY", "k")
    dl_calls = 0

    def fake_datalab(b, s):
        nonlocal dl_calls
        dl_calls += 1
        return [OcrToken(text="datalab text", bbox=(1, 1, 20, 10), conf=0.95)]

    monkeypatch.setattr(intake_main, "_datalab_tokens", fake_datalab)
    cloud_res = intake_main._run_ocr(raw, cfg, "light", raw, sha256=sha)
    assert dl_calls == 1
    assert cloud_res.engine == "datalab"
    assert cloud_res.text == "datalab text"


# --------------------------------------------------------------------------- #
# 8. _openai_chat HTTP 200 error JSON handled gracefully
# --------------------------------------------------------------------------- #
def test_openai_chat_http_200_error_json_returns_chat_error(monkeypatch):
    import requests
    from investigator.client import LlmClient

    cfg = load_config()
    cfg.assistant.backend = "openrouter"
    cfg.assistant.allow_network = True
    monkeypatch.setenv("OPENROUTER_API_KEY", "sk-test")

    class RespErr:
        status_code = 200

        def raise_for_status(self):
            return None

        def json(self):
            return {"error": {"message": "upstream overloaded", "code": 503}}

    monkeypatch.setattr(requests, "post", lambda *a, **kw: RespErr())
    res = LlmClient(cfg).chat([{"role": "user", "content": "hi"}])
    assert res.error == "upstream overloaded"
    assert res.content == ""

    class RespEmpty:
        status_code = 200

        def raise_for_status(self):
            return None

        def json(self):
            return {}

    monkeypatch.setattr(requests, "post", lambda *a, **kw: RespEmpty())
    res2 = LlmClient(cfg).chat([{"role": "user", "content": "hi"}])
    assert res2.error


# --------------------------------------------------------------------------- #
# 9. P2 Vietnamese localization checks
# --------------------------------------------------------------------------- #
def test_p2_vietnamese_localization(tmp_path):
    from common.threat_feeds import ThreatIntelStore
    from detectors.analyzers.scam_patterns import ScamPatternsAnalyzer
    from intake.main import ingest_text
    from intake.schema import EmailArtifact, SourceType
    from investigator.client import _REMOTE_BLOCKED

    skipped = ScamPatternsAnalyzer().analyze(EmailArtifact(artifact_id="x", body_text=None), Config())[0]
    assert "không có nội dung" in skipped.description

    fam = ScamPatternsAnalyzer().analyze(
        ingest_text("Mẹ ơi con đổi số mới, chuyển khoản gấp 2tr đừng nói với bố", SourceType.CHAT),
        Config(),
    )
    fam_f = next(f for f in fam if f.id == "SCAM_FAMILY_IN_DISTRESS")
    assert "người thân" in fam_f.title.lower()

    cfg = Config()
    cfg.threat_intel.db_path = str(tmp_path / "intel.sqlite")
    store = ThreatIntelStore(cfg)
    try:
        rep = store.lookup_ip("10.0.0.1")
        assert "không định tuyến" in (rep.get("detail") or "")
    finally:
        store.close()

    assert "Cài đặt" in _REMOTE_BLOCKED
