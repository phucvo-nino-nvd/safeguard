from __future__ import annotations

import os
import tempfile

import pytest
from unittest.mock import ANY

from common.config import load_config
from common.config import apply_overrides, save_overrides
from phases.investigator.chat import Assistant, build_memory
from common.schema import ChatResult
from tests.mock_llm import MockLlmClient
from common.store.main import SessionStore
from phases.investigator.tools.main import REGISTRY, _permitted, call_tool, enabled_tools


@pytest.fixture
def tmp():
    with tempfile.TemporaryDirectory() as d:
        yield d


def _cfg(tmp, **over):
    cfg = load_config()
    cfg.assistant.enable_assistant = True
    cfg.assistant.backend = "mock"
    cfg.assistant.db_path = os.path.join(tmp, "s.sqlite")
    cfg.assistant.settings_path = os.path.join(tmp, "settings.json")
    for k, v in over.items():
        setattr(cfg.assistant, k, v)
    return cfg


def _run(cfg, client, msg="hi"):
    store = SessionStore(cfg)
    store.connect()
    try:
        sid = store.create_session()["id"]
        events = list(Assistant(cfg, store, client=client).run(sid, msg))
        return sid, events, store
    finally:
        store.close()


def test_answer_directly(tmp):
    _sid, events, _ = _run(_cfg(tmp), MockLlmClient(_cfg(tmp), [ChatResult(content="looks benign")]))
    kinds = [e["type"] for e in events]
    assert "done" in kinds and "tool_call" not in kinds
    assert events[-1]["content"] == "looks benign"


def test_tool_then_answer(tmp):
    cfg = _cfg(tmp)
    client = MockLlmClient(cfg, [
        ChatResult(tool_calls=[{"name": "analyze_content",
                                "arguments": {"kind": "url",
                                              "value": "http://paypal.com.secure-verify-desk.com/login"},
                                "id": "c1"}]),
        ChatResult(content="likely phishing"),
    ])
    sid, events, store = _run(cfg, client, "check this")
    tcs = [e for e in events if e["type"] == "tool_call"]
    trs = [e for e in events if e["type"] == "tool_result"]
    turn = next(e for e in events if e["type"] == "turn")
    with store:
        assert turn["message_id"] == next(m["id"] for m in store.get_messages(sid) if m["role"] == "user")
    assert tcs[0]["call_id"] == trs[0]["call_id"] == "c1"
    assert tcs and tcs[0]["name"] == "analyze_content"
    assert trs and any(f["severity"] == "high" for f in trs[0]["result"]["top_findings"])
    assert events[-1]["type"] == "done"
    assert any(e["type"] == "status" for e in events)


def test_tool_turn_empty_content_still_completes(tmp):
    cfg = _cfg(tmp)
    client = MockLlmClient(cfg, [
        ChatResult(tool_calls=[{"name": "web_search",
                                "arguments": {"query": "paypal.com"}, "id": "c1"}]),
        ChatResult(content=""),
    ])
    _sid, events, _ = _run(cfg, client, "check paypal.com")
    kinds = [e["type"] for e in events]
    assert "tool_result" in kinds
    assert kinds[-1] == "done" and events[-1]["content"] == ""


def test_iteration_limit_forces_final_answer(tmp):
    cfg = _cfg(tmp, max_iterations=2)
    call = ChatResult(tool_calls=[{"name": "web_search", "arguments": {"query": "x.vn"}, "id": "c"}])
    client = MockLlmClient(cfg, [call, call, ChatResult(content="kết luận")])
    _sid, events, _ = _run(cfg, client, "check x.vn")
    assert sum(e["type"] == "tool_result" for e in events) == 2
    assert events[-1] == {"type": "done", "content": "kết luận"}


def test_openai_stream_assembles_tool_calls(monkeypatch):
    import json as _json

    import requests

    from common.llm import LlmClient

    deltas = [{"content": "Để mình "}, {"content": "tra."},
              {"tool_calls": [{"index": 0, "id": "c1", "function": {"name": "web_search", "arguments": ""}}]},
              {"tool_calls": [{"index": 0, "function": {"arguments": "{\"domain\":"}}]},
              {"tool_calls": [{"index": 0, "function": {"arguments": "\"x.vn\"}"}}]}]
    lines = [b"data: " + _json.dumps({"choices": [{"delta": d}]}).encode() for d in deltas] + [b"data: [DONE]"]

    class Resp:
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def raise_for_status(self): pass
        def iter_lines(self): return iter(lines)

    monkeypatch.setattr(requests, "post", lambda *a, **k: Resp())
    monkeypatch.setenv("OPENROUTER_API_KEY", "sk-or-test")
    cfg = load_config()
    cfg.assistant.backend = "openrouter"
    out = list(LlmClient(cfg).stream([{"role": "user", "content": "x"}], tools=[{"name": "web_search"}]))
    assert [p for k, p in out if k == "token"] == ["Để mình ", "tra."]
    assert out[-1][1].tool_calls == [{"name": "web_search", "arguments": {"domain": "x.vn"}, "id": "c1"}]


def test_first_turn_titles_the_case_once_and_respects_a_manual_name(tmp):
    cfg = _cfg(tmp, allowed_tools=[])
    client = MockLlmClient(cfg, [ChatResult(content="trả lời 1"), ChatResult(content='"Jee Agency tuyển thực tập"'),
                                 ChatResult(content="trả lời 2"), ChatResult(content="KHÔNG DÙNG")])
    store = SessionStore(cfg)
    store.connect()
    try:
        sid = store.create_session("iamfinethankyou_hihi")["id"]
        list(Assistant(cfg, store, client=client).run(sid, "kiểm tra link này"))
        assert store.get_session(sid)["title"] == "Jee Agency tuyển thực tập"
        list(Assistant(cfg, store, client=client).run(sid, "thế còn email?"))
        assert store.get_session(sid)["title"] == "Jee Agency tuyển thực tập" and client.calls == 3
        store.rename_session(sid, "Vụ của tôi")
        store.truncate_turn(sid, 0)
        list(Assistant(cfg, store, client=client).run(sid, "làm lại"))
        assert store.get_session(sid)["title"] == "Vụ của tôi"
    finally:
        store.close()


def test_no_tools_path_streams(tmp):
    cfg = _cfg(tmp, allowed_tools=[])
    client = MockLlmClient(cfg, [ChatResult(content="xin chào")])
    _sid, events, _ = _run(cfg, client, "hi")
    kinds = [e["type"] for e in events]
    assert "token" in kinds and "tool_call" not in kinds
    assert kinds[-1] == "done" and events[-1]["content"] == "xin chào"


def test_permission_denied_then_enabled(tmp):
    cfg = _cfg(tmp, allowed_tools=["analyze_content", "web_search"], allow_web_search=False)
    assert not _permitted(REGISTRY["web_search"], cfg)
    assert "web_search" not in [t["name"] for t in enabled_tools(cfg)]
    assert "denied" in call_tool("web_search", {"query": "x"}, cfg)["error"]
    cfg.assistant.allow_web_search = True
    assert _permitted(REGISTRY["web_search"], cfg)
    assert "web_search" in [t["name"] for t in enabled_tools(cfg)]


def test_fetch_page_rides_on_web_search(tmp):
    cfg = _cfg(tmp, allowed_tools=["fetch_page"], allow_web_search=False)
    assert not _permitted(REGISTRY["fetch_page"], cfg)
    cfg.assistant.allow_web_search = True
    assert _permitted(REGISTRY["fetch_page"], cfg)


def test_local_tools_always_permitted(tmp):
    cfg = _cfg(tmp)
    out = call_tool("analyze_content", {"kind": "url", "value": "http://paypa1.com/login"}, cfg)
    assert "top_findings" in out and "verdict" not in out and "score" not in out


def _analyzed_fixture():
    from pathlib import Path
    from phases.risk_detection.main import analyze_bytes
    path = Path(__file__).parents[1] / "fixtures" / "spoofed_paypal.eml"
    return analyze_bytes(path.read_bytes(), load_config())


def test_analyze_content_artifact_id_beats_kind(tmp):
    cfg = _cfg(tmp)
    art, res = _analyzed_fixture()
    resolver = lambda aid: res if aid == art.artifact_id else None  # noqa: E731
    out = call_tool("analyze_content",
                    {"kind": "eml", "value": "sospechoso.eml", "artifact_id": art.artifact_id}, cfg, resolver)
    assert any(f["severity"] == "high" for f in out["top_findings"])
    bad = call_tool("analyze_content", {"kind": "eml", "value": "x", "artifact_id": "nope"}, cfg, resolver)
    assert "error" in bad


def _case_session(cfg, text):
    store = SessionStore(cfg)
    store.connect()
    sid = store.create_session()["id"]
    store.add_attachment(sid, "e1", "chat.txt", "text", text=text)
    return store, sid


def test_chat_emits_evidence_and_an_error_when_investigator_is_unavailable(tmp):
    import json as _json

    cfg = _cfg(tmp, allowed_tools=[])
    text = "Bán iPhone 13 giá 9tr. Gửi mình mã OTP để giữ máy nhé"
    facts = {"seller_requests": [{"value": "gửi OTP", "source": "e1", "quote": "Gửi mình mã OTP để giữ máy nhé"}]}
    client = MockLlmClient(cfg, [ChatResult(content=_json.dumps(facts, ensure_ascii=False))])
    store, sid = _case_session(cfg, text)
    try:
        events = list(Assistant(cfg, store, client=client).run(sid, "có an toàn không?"))
        case = next(e for e in events if e["type"] == "case")["assessment"]
        assert case["verdict"] is None
        assert "TXN_OTP_REQUEST" in {r["finding_id"] for r in case["reasons"]}
        assert {"type": "status", "stage": "extracting"} in events
        stages = [e["name"] for e in events if e.get("stage") == "assessing"]
        assert stages == ["detect", "lookup", "rules", "investigate"]
        assert events.index({"type": "status", "stage": "assessing", "name": "investigate"}) < events.index(next(e for e in events if e["type"] == "case"))
        assert events[-1]["type"] == "error" and not any(e["type"] in ("token", "done") for e in events)
        assert len(store.get_facts(sid)) == 1

        events = list(Assistant(cfg, store, client=client).run(sid, "thế giờ sao"))
        assert {"type": "status", "stage": "extracting"} not in events and len(store.get_facts(sid)) == 1
        assert client.calls == 1
        assert all(m["role"] != "assistant" for m in store.get_messages(sid))
    finally:
        store.close()


def test_failed_extraction_preserves_missing_evidence_on_agent_error(tmp):
    cfg = _cfg(tmp, allowed_tools=[])
    client = MockLlmClient(cfg, [ChatResult(error="ConnectionError")])
    store, sid = _case_session(cfg, "Bán MacBook giá 12tr")
    try:
        events = list(Assistant(cfg, store, client=client).run(sid, "sao rồi"))
        assert any(e.get("stage") == "extract_failed" for e in events)
        case = next(e for e in events if e["type"] == "case")["assessment"]
        assert case["verdict"] is None and case["missing"] == ["facts_not_extracted"]
        assert events[-1]["type"] == "error" and client.calls == 1
    finally:
        store.close()


def test_searxng_blocks_private_hosts():
    from common.tools.websearch import _searxng_host_allowed, web_search
    assert _searxng_host_allowed("169.254.169.254") is False
    assert _searxng_host_allowed("127.0.0.1") is False
    assert _searxng_host_allowed("10.0.0.5") is False
    assert _searxng_host_allowed("8.8.8.8") is True
    cfg = load_config()
    cfg.assistant.web_search_provider = "searxng"
    cfg.assistant.searxng_url = "http://169.254.169.254"
    assert web_search("x", cfg) == []


def test_session_persistence_round_trip(tmp):
    cfg = _cfg(tmp)
    s1 = SessionStore(cfg)
    s1.connect()
    sid = s1.create_session("t")["id"]
    s1.add_message(sid, "user", "xin chào")
    s1.add_message(sid, "assistant", "hi")
    s1.add_message(sid, "tool", "{}", tool_name="analyze_content")
    s1.add_attachment(sid, "aid1", "m.eml", "eml")
    s1.close()

    s2 = SessionStore(cfg)
    s2.connect()
    assert [m["role"] for m in s2.get_messages(sid)] == ["user", "assistant", "tool"]
    mem = build_memory(s2, sid)
    assert mem[0]["role"] == "system" and "aid1" in mem[0]["content"]
    assert s2.delete_session(sid) is True and s2.get_session(sid) is None
    s2.close()


def test_session_rename_and_autotitle(tmp):
    cfg = _cfg(tmp)
    s = SessionStore(cfg)
    s.connect()
    sid = s.create_session()["id"]
    assert s.get_session(sid)["title"] == "New session"
    s.add_message(sid, "user", "tin nhắn Viettel Post có link lạ này có an toàn không?")
    assert s.get_session(sid)["title"].startswith("tin nhắn Viettel Post")
    assert s.rename_session(sid, "  Viettel Post SMS  ") is True
    assert s.get_session(sid)["title"] == "Viettel Post SMS"
    assert s.rename_session(sid, "   ") is False
    s.close()


def test_settings_overlay_and_secret_exclusion(tmp):
    cfg = _cfg(tmp, enable_assistant=False)
    eff = save_overrides(cfg, {"allow_web_search": True, "openai_key_env": "HACK", "temperature": 0.5})
    assert eff["allow_web_search"] is True
    assert "openai_key_env" not in eff
    applied = apply_overrides(cfg)
    assert applied.assistant.allow_web_search is True and applied.assistant.temperature == 0.5


def test_settings_rejects_bad_type(tmp):
    cfg = _cfg(tmp)
    with pytest.raises(Exception):
        save_overrides(cfg, {"max_iterations": "not-an-int"})


def test_api_status_settings_and_sse(tmp, monkeypatch):
    import requests
    monkeypatch.setenv("OPENROUTER_API_KEY", "k")
    monkeypatch.setattr(requests, "post", lambda *a, **k: (_ for _ in ()).throw(requests.ConnectionError("offline")))
    pytest.importorskip("httpx")
    from fastapi.testclient import TestClient

    from api.router import app
    from common import config as S
    orig = (S.CONFIG.assistant.db_path, S.CONFIG.assistant.settings_path,
            S.CONFIG.assistant.enable_assistant, S.CONFIG.assistant.backend)
    S.CONFIG.assistant.db_path = os.path.join(tmp, "api.sqlite")
    S.CONFIG.assistant.settings_path = os.path.join(tmp, "api_settings.json")
    S.CONFIG.assistant.enable_assistant = False
    S.reload()
    try:
        c = TestClient(app)
        assert c.get("/assistant/status").json()["enabled"] is False
        sid = c.post("/assistant/sessions").json()["id"]
        assert c.post("/assistant/chat", json={"session_id": sid, "message": "x"}).status_code == 501
        assert c.patch("/settings", content=b"not json").status_code == 400
        assert c.patch("/settings", json=[1, 2, 3]).status_code == 400
        assert c.post("/assistant/chat", content=b"").status_code == 400
        c.patch("/settings", json={"assistant": {"enable_assistant": True, "backend": "openrouter"}})
        assert c.get("/assistant/status").json()["available"] is True
        chat = c.post("/assistant/chat", json={"session_id": sid, "message": "hi"})
        assert chat.status_code == 200
        assert "data:" in chat.text and "[DONE]" in chat.text
    finally:
        (S.CONFIG.assistant.db_path, S.CONFIG.assistant.settings_path,
         S.CONFIG.assistant.enable_assistant, S.CONFIG.assistant.backend) = orig
        S.reload()


def test_attachments_keep_upload_order_and_text(tmp):
    s = SessionStore(_cfg(tmp))
    s.connect()
    sid = s.create_session()["id"]
    for i in range(8):
        s.add_attachment(sid, f"a{i}", f"f{i}", "text", text=f"t{i}")
    atts = s.get_attachments(sid)
    assert [a["artifact_id"] for a in atts] == [f"a{i}" for i in range(8)]
    assert atts[0]["text"] == "t0"
    assert s.add_facts(sid, "{}")["version"] == 1
    assert s.add_facts(sid, "{}")["version"] == 2
    s.delete_session(sid)
    assert s.get_facts(sid) == []
    s.close()


def test_db_and_artifacts_from_older_schemas_still_load(tmp):
    import sqlite3

    from common.schema import EmailArtifact

    c = sqlite3.connect(os.path.join(tmp, "s.sqlite"))
    c.execute("CREATE TABLE attachments (id TEXT PRIMARY KEY, session_id TEXT NOT NULL, artifact_id TEXT, "
              "filename TEXT, kind TEXT, sha256 TEXT, bytes_ref TEXT, created TEXT NOT NULL)")
    c.execute("CREATE TABLE facts (id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT NOT NULL, "
              "based_on TEXT NOT NULL, facts TEXT NOT NULL, model TEXT, created TEXT NOT NULL)")
    c.commit()
    c.close()
    s = SessionStore(_cfg(tmp))
    s.connect()
    sid = s.create_session()["id"]
    s.add_attachment(sid, "a", "f", "text", text="xin chào")
    assert s.get_attachments(sid)[0]["text"] == "xin chào"
    assert s.add_facts(sid, "{}")["version"] == 1
    s.close()
    old = ('{"artifact_id": "a", "from_name": "x", "headers": {}, "raw_size": 3, "ocr_theme": "dark", '
           '"attachments": [{"filename": "f.docm", "size": 9, "content_disposition": "attachment"}]}')
    assert EmailArtifact.model_validate_json(old).attachments[0].filename == "f.docm"


def test_case_evidence_upload_works_without_the_assistant(tmp):
    import json as _json

    from fastapi.testclient import TestClient

    from api.router import app
    from common import config as S
    from common.schema import EmailArtifact

    a = S.CONFIG.assistant
    orig = (a.db_path, a.settings_path, a.enable_assistant)
    a.db_path, a.settings_path = os.path.join(tmp, "up.sqlite"), os.path.join(tmp, "up.json")
    a.enable_assistant = False
    S.reload()
    try:
        api = TestClient(app)
        assert api.post("/cases/nope/evidence", data={"text": "x"}).status_code == 404
        sid = api.post("/assistant/sessions").json()["id"]
        assert api.post(f"/cases/{sid}/evidence").status_code == 400
        assert api.post(f"/cases/{sid}/evidence", data={"text": "a", "url": "b.vn"}).status_code == 400
        r1 = api.post(f"/cases/{sid}/evidence",
                      files={"file": ("chat.txt", "Cọc trước 2tr nhé".encode(), "text/plain")})
        r2 = api.post(f"/cases/{sid}/evidence", data={"url": "https://viettelpost.vn-giaolai.com/thanh-toan"})
        assert r1.status_code == r2.status_code == 200, (r1.text, r2.text)
        assert r2.json() == {"artifact_id": r2.json()["artifact_id"], "kind": "url"}
        atts = api.get(f"/assistant/session/{sid}").json()["attachments"]
        assert [x["kind"] for x in atts] == ["text", "url"] and atts[0]["text"] == "Cọc trước 2tr nhé"

        store = SessionStore(S.effective())
        store.connect()
        art = EmailArtifact.model_validate_json(store.get_artifact_json(sid, r2.json()["artifact_id"]))
        store.close()
        assert art.urls and art.urls[0].host == "viettelpost.vn-giaolai.com"
        assert _json.loads(art.model_dump_json())["source_type"] == "url"
    finally:
        a.db_path, a.settings_path, a.enable_assistant = orig
        S.reload()


def test_openrouter_needs_key_and_sends_openai_wire_format(monkeypatch):
    import requests
    from common.config import load_config
    from common.llm import LlmClient

    sent = []

    class _R:
        def raise_for_status(self): pass
        def json(self): return {"choices": [{"message": {"content": "ok"}}]}

    monkeypatch.setattr(requests, "post", lambda url, **kw: sent.append((url, kw)) or _R())
    cfg = load_config()
    cfg.assistant.backend, cfg.assistant.model = "openrouter", "qwen/qwen-2.5-72b-instruct"
    monkeypatch.setenv("OPENROUTER_API_KEY", "sk-or-test")
    history = [
        {"role": "user", "content": "check"},
        {"role": "assistant", "content": "", "tool_calls": [{"name": "web_search", "arguments": {"d": "x.vn"}, "id": "c1"}]},
        {"role": "tool", "content": "{}"},
    ]

    monkeypatch.delenv("OPENROUTER_API_KEY")
    assert LlmClient(cfg).chat(history).error and sent == []
    monkeypatch.setenv("OPENROUTER_API_KEY", "sk-or-test")

    assert LlmClient(cfg).chat(history).content == "ok"
    url, kw = sent[0]
    assert url == "https://openrouter.ai/api/v1/chat/completions"
    assert kw["headers"]["Authorization"] == "Bearer sk-or-test"
    asst, tool = kw["json"]["messages"][1], kw["json"]["messages"][2]
    assert asst["tool_calls"] == [{"id": "c1", "type": "function",
                                   "function": {"name": "web_search", "arguments": '{"d": "x.vn"}'}}]
    assert tool["tool_call_id"] == "c1"
    assert history[1]["tool_calls"][0]["name"] == "web_search"


def test_image_evidence_keeps_boxes_and_serves_the_image(tmp, monkeypatch):
    import zlib, struct

    from fastapi.testclient import TestClient

    import common.store.main as store_main
    from api.router import app
    from common import config as S
    from phases.extractor.preprocess import intake as intake_main
    from common.schema import OcrToken

    w, h = 200, 100
    raw = b"".join(b"\x00" + b"\xff\xff\xff" * w for _ in range(h))
    chunk = lambda t, d: struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)  # noqa: E731
    png = (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
           + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))

    monkeypatch.setattr(store_main, "MEDIA_DIR", __import__("pathlib").Path(tmp) / "media")
    monkeypatch.setattr(intake_main, "_preprocess", lambda data, cfg: (data, "light"))
    monkeypatch.setattr(intake_main, "_image_size", lambda image, data: (w, h))
    monkeypatch.setenv("DATALAB_API_KEY", "k")
    monkeypatch.setattr(intake_main, "_datalab_tokens",
                        lambda raw, size: [OcrToken(text="cọc trc 40", bbox=(20, 10, 100, 20), conf=0.9)])
    a = S.CONFIG.assistant
    orig = (a.db_path, a.settings_path)
    a.db_path, a.settings_path = os.path.join(tmp, "img.sqlite"), os.path.join(tmp, "img.json")
    S.reload()
    S.CONFIG.assistant.allow_web_search = S.CONFIG.assistant.allow_cloud_ocr = True
    try:
        api = TestClient(app)
        sid = api.post("/assistant/sessions").json()["id"]
        assert api.post(f"/cases/{sid}/evidence", files={"file": ("chat.png", png, "image/png")}).status_code == 200
        att = api.get(f"/assistant/session/{sid}").json()["attachments"][0]
        assert att["image"] is True
        assert att["boxes"] == [{"text": "cọc trc 40", "x": 0.1, "y": 0.1, "w": 0.5, "h": 0.2}]
        img = api.get(f"/assistant/session/{sid}/evidence/{att['id']}/image")
        assert img.status_code == 200 and img.headers["content-type"] == "image/png" and img.content == png
        assert api.get(f"/assistant/session/{sid}/evidence/nope/image").status_code == 404
        transcript = api.get(f"/assistant/session/{sid}/evidence/{att['id']}/text")
        assert transcript.status_code == 200 and transcript.text == att["text"]
        assert transcript.headers["content-type"].startswith("text/plain")
        assert api.get(f"/assistant/session/another-case/evidence/{att['id']}/text").status_code == 404
        assert api.delete(f"/assistant/session/{sid}/evidence/{att['id']}").status_code == 200
        assert api.get(f"/assistant/session/{sid}/evidence/{att['id']}/text").status_code == 404
        assert api.get(f"/assistant/session/{sid}").json()["attachments"] == []
        assert not list(store_main.MEDIA_DIR.iterdir())
        assert api.delete(f"/assistant/session/{sid}/evidence/{att['id']}").status_code == 404
        api.post(f"/cases/{sid}/evidence", files={"file": ("chat.png", png, "image/png")})
        api.delete(f"/assistant/session/{sid}")
        assert not list(store_main.MEDIA_DIR.iterdir())
    finally:
        a.db_path, a.settings_path = orig
        S.reload()


def test_only_photos_marked_as_product_go_to_reverse_image_search(tmp, monkeypatch):
    from fastapi.testclient import TestClient

    import common.store.main as store_main
    from api.router import app
    from common import config as S
    from phases.extractor.preprocess import intake as intake_main
    from common.schema import OcrToken

    sent = []
    monkeypatch.setattr(store_main, "MEDIA_DIR", __import__("pathlib").Path(tmp) / "media")
    monkeypatch.setattr(intake_main, "_preprocess", lambda data, cfg: (data, "light"))
    monkeypatch.setattr(intake_main, "_image_size", lambda image, data: (100, 100))
    monkeypatch.setenv("DATALAB_API_KEY", "k")
    monkeypatch.setattr(intake_main, "_datalab_tokens", lambda raw, size: [OcrToken(text="iphone 15", bbox=(1, 1, 50, 10), conf=0.9)])
    monkeypatch.setattr("phases.extractor.api.reverse_image",
                        lambda data, sha: sent.append(data) or ("hit", "7 trang, 2 ảnh trùng hoàn toàn", ["https://shop-khac.vn/sp/1"]))
    a = S.CONFIG.assistant
    orig = (a.db_path, a.settings_path)
    a.db_path, a.settings_path = os.path.join(tmp, "rv.sqlite"), os.path.join(tmp, "rv.json")
    S.reload()
    S.CONFIG.assistant.allow_web_search = S.CONFIG.assistant.allow_cloud_ocr = True
    try:
        api = TestClient(app)
        sid = api.post("/assistant/sessions").json()["id"]
        api.post(f"/cases/{sid}/evidence", files={"file": ("chat.png", b"chat-bytes", "image/png")})
        api.post(f"/cases/{sid}/evidence", files={"file": ("sp.png", b"product-bytes", "image/png")}, data={"product": "true"})
        assert sent == [b"product-bytes"]
        case = api.get(f"/assess/{sid}").json()
        assert any(r["finding_id"] == "IMAGE_FOUND_ONLINE" and r["severity"] == "medium" for r in case["reasons"])
        assert {"target": "sp.png", "kind": "image", "check": "reverse_image", "status": "hit",
                "detail": "7 trang, 2 ảnh trùng hoàn toàn", "reviews": [], "url": None, "evidence_ids": [ANY]} in case["checks"]
        assert "reverse_image" not in case["not_checked"]
    finally:
        a.db_path, a.settings_path = orig
        S.reload()


def test_truncate_turn_drops_that_question_and_everything_after(tmp):
    store = SessionStore(_cfg(tmp))
    sid = store.create_session()["id"]
    for role, text in [("user", "q1"), ("assistant", "a1"), ("user", "q2"), ("tool", "{}"), ("assistant", "a2 sai")]:
        store.add_message(sid, role, text)
    store.truncate_turn(sid, 1)
    assert [m["content"] for m in store.get_messages(sid)] == ["q1", "a1"]
    store.truncate_turn(sid, 5)
    assert len(store.get_messages(sid)) == 2
    store.close()


def test_system_prompt_supports_extracted_link_content():
    from phases.investigator.context import EXPLAIN_PROMPT as SYSTEM_PROMPT

    assert "Bạn không mở được trang web" not in SYSTEM_PROMPT
    assert "Jina Reader" in SYSTEM_PROMPT
    assert "nội dung trang đã trích" in SYSTEM_PROMPT


def test_result_version_5_invalidates_v4_cache(tmp):
    from common.store.main import RESULT_VERSION

    assert RESULT_VERSION >= 5
    store = SessionStore(_cfg(tmp))
    sid = store.create_session()["id"]
    store.add_attachment(sid, "aid1", "link.txt", "url", result_json='{"score": 0}')
    store.connect().execute("UPDATE attachments SET result_v=4 WHERE session_id=? AND artifact_id=?", (sid, "aid1"))
    store.connect().commit()
    assert store.get_result_json(sid, "aid1") is None
    store.set_result_json(sid, "aid1", '{"score": 1}')
    assert store.get_result_json(sid, "aid1") == '{"score": 1}'
    store.close()


@pytest.mark.parametrize("memory", [True, False])
def test_case_chat_answers_current_question_using_verified_evidence(tmp, monkeypatch, memory):
    import json as _json
    import phases.investigator.main as ig

    def fake_investigate(store, sid, config, **kw):
        yield {"type": "tool_call", "name": "check_bank_account", "arguments": {"account_number": "123"}}
        yield {"type": "tool_result", "name": "check_bank_account", "result": {"status": "no_match"}}
        return {"verdict": "LOW_RISK", "tools_called": ["check_bank_account"], "floors_applied": [],
                "reasons": [{"text": "Tài khoản đứng tên công ty", "quote": "CÔNG TY A | B", "evidence_id": "e1", "grounded": True},
                            {"text": "bịa", "quote": "không có", "evidence_id": "e1", "grounded": False}]}

    monkeypatch.setattr(ig, "investigate", fake_investigate)
    cfg = _cfg(tmp, backend="openai", memory_enabled=memory)
    question = "chuyển được không?"
    followup = "Tên người nhận ghi gì?"
    replies = ["Hãy kiểm tra hàng trước khi chuyển cọc.", "Trong bằng chứng 1, tên được ghi là CÔNG TY A | B."]
    client = MockLlmClient(cfg, [ChatResult(content="{}"), ChatResult(content=replies[0]),
                                 ChatResult(content="Kiểm tra chuyển cọc"), ChatResult(content=replies[1])])
    store, sid = _case_session(cfg, "Chuyển cọc vào tài khoản CÔNG TY A | B, ship COD kiểm hàng")
    try:
        assistant = Assistant(cfg, store, client=client)
        for ask, reply in zip([question, followup], replies):
            events = list(assistant.run(sid, ask))
            case = next(e for e in events if e["type"] == "case")["assessment"]
            assert (case["verdict"], case["summary"]) == ("low_risk", "Tài khoản đứng tên công ty")
            if ask == question:
                assert [e["type"] for e in events if e["type"].startswith("tool")] == ["tool_call", "tool_result"]
            assert "".join(e["text"] for e in events if e["type"] == "token") == reply
            assert events[-1] == {"type": "done", "content": reply}

        messages = client.last_messages
        assert messages[-1] == {"role": "user", "content": followup}
        assert any(m["content"] == replies[0] for m in messages) is memory
        ctx = _json.loads(messages[1]["content"])
        assert ctx["verdict"] == "low_risk" and ctx["agent"]["reasons"][0]["quote"] == "CÔNG TY A | B"
        assert "bịa" not in messages[1]["content"] and "transfer_gate" not in ctx
        assert ctx["evidence"][0]["number"] == 1 and ctx["evidence"][0]["id"] == "e1"
        assert [m["content"] for m in store.get_messages(sid) if m["role"] == "assistant"] == replies
    finally:
        store.close()


@pytest.mark.parametrize("interrupted", [False, True])
def test_reply_retries_before_emitting_text_only(tmp, monkeypatch, interrupted):
    import requests
    from common.llm import LlmClient

    client = LlmClient(_cfg(tmp, backend="openai"))
    monkeypatch.setattr(client, "available", lambda: True)
    monkeypatch.setattr("common.llm.time.sleep", lambda _: None)
    calls = []

    def stream(*args, **kwargs):
        calls.append(1)
        if interrupted:
            yield "token", "đang viết"
        if len(calls) <= 2:
            raise requests.Timeout()
        yield "token", "đã xong"
        yield "done", ChatResult(content="đã xong")

    monkeypatch.setattr(client, "_stream_chunks", stream)
    events = list(client.stream([{"role": "user", "content": "hỏi"}], max_retries=2))
    if interrupted:
        assert len(calls) == 1 and [kind for kind, _ in events] == ["token", "error"]
    else:
        assert len(calls) == 3 and events == [("token", "đã xong"), ("done", ChatResult(content="đã xong"))]
