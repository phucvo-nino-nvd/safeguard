from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import cv2
import numpy as np

import phases.investigator.assessment as assessor_main
from common import config as S
from common.config import load_config
from common.tools import vision_inspect
from phases.extractor import main as extractor_main
from phases.extractor.preprocess import audio as intake_audio
from phases.investigator import chat as explainer_main
from common.llm import LlmClient, wire_messages
from tests.mock_llm import MockLlmClient
from phases.investigator.chat import Assistant, build_memory
from common.schema import ChatResult
from common.store.main import SessionStore


def _base_cfg(tmp_path: Path, **over):
    cfg = load_config()
    cfg.assistant.enable_assistant = True
    cfg.assistant.backend = "mock"
    cfg.assistant.db_path = str(tmp_path / "sessions.sqlite")
    cfg.assistant.settings_path = str(tmp_path / "settings.json")
    cfg.threat_intel.db_path = str(tmp_path / "intel.sqlite")
    for k, v in over.items():
        setattr(cfg.assistant, k, v)
    return cfg


def test_openrouter_vision_routing_tiering_and_max_tokens(tmp_path):
    cfg = _base_cfg(
        tmp_path,
        backend="openrouter",
        model="openai/gpt-oss-120b",
        cloud_vision_model="google/gemini-2.5-flash",
        extract_model="google/gemini-2.5-flash",
    )
    client = LlmClient(cfg)
    assert client.model_for(["img"]) == "google/gemini-2.5-flash"
    assert client.model_for(None, model_override="google/gemini-2.5-flash") == "google/gemini-2.5-flash"

    msgs = [{"role": "user", "content": "hi"}]
    assert client.payload(msgs, None, None, False, max_tokens=None)["max_tokens"] == 1600
    assert client.payload(msgs, None, None, False, max_tokens=1400)["max_tokens"] == 1400
    assert client.payload(msgs, None, None, False, json_schema={"type": "object"})["reasoning"] == {"effort": "low"}
    assert "reasoning" not in client.payload(msgs, None, None, False)

    mock_client = MockLlmClient(cfg, [ChatResult(content='{"deal_type": "electronics"}')])
    facts = extractor_main.extract(
        {"e1": "bán laptop giá 5tr"},
        mock_client,
        model="google/gemini-2.5-flash",
    )
    assert facts.deal_type == "electronics"
    assert mock_client.last_model == "google/gemini-2.5-flash"
    assert mock_client.last_max_tokens == 4000


def test_vllm_thinking_switch_reaches_extractor_and_investigator(tmp_path, monkeypatch):
    from common.llm import PROVIDERS
    from phases.investigator.main import make_llm

    monkeypatch.setenv("VLLM_API_KEY", "dummy")
    monkeypatch.setitem(PROVIDERS, "vllm", ("http://127.0.0.1:8082/v1", "VLLM_API_KEY"))
    msgs = [{"role": "user", "content": "hi"}]
    on = _base_cfg(tmp_path, backend="vllm", model="Qwen/Qwen3.8-27B")
    off = _base_cfg(tmp_path, backend="vllm", model="Qwen/Qwen3.8-27B", thinking=False)
    assert "chat_template_kwargs" not in LlmClient(on).payload(msgs, None, None, False)
    assert LlmClient(off).payload(msgs, None, None, False)["chat_template_kwargs"] == {"enable_thinking": False}
    assert not make_llm(on).extra_body
    assert make_llm(off).extra_body == {"chat_template_kwargs": {"enable_thinking": False}}


def test_demo_titled_session_skips_llm_title_and_openrouter_title_uses_tier(tmp_path):
    cfg = _base_cfg(tmp_path, backend="mock")
    store = SessionStore(cfg)
    store.connect()
    try:
        sid = store.create_session("Demo 1", titled=True)["id"]
        mock_client = MockLlmClient(cfg, [ChatResult(content="Bạn muốn kiểm tra mẫu laptop nào?")])
        events = list(Assistant(cfg, store, client=mock_client).run(sid, "Tóm tắt"))
        assert events[-1] == {"type": "done", "content": "Bạn muốn kiểm tra mẫu laptop nào?"}
        assert mock_client.calls == 1
        assert store.get_session(sid)["title"] == "Demo 1"

        untitled_sid = store.create_session()["id"]
        or_cfg = _base_cfg(
            tmp_path,
            backend="openrouter",
            model="openai/gpt-oss-120b",
            extract_model="google/gemini-2.5-flash",
        )
        or_mock = MockLlmClient(or_cfg, [ChatResult(content="Laptop giá rẻ")])
        Assistant(or_cfg, store, client=or_mock)._title(untitled_sid, "q", "a")
        assert or_mock.last_model == "google/gemini-2.5-flash"
        assert or_mock.last_max_tokens == 40
    finally:
        store.close()


def test_hydrate_unread_urls_prevents_double_extract_in_same_turn(tmp_path, monkeypatch):
    cfg = _base_cfg(
        tmp_path,
        backend="mock",
        allow_web_search=True,
    )

    monkeypatch.setattr(
        "common.tools.web_live.page_text",
        lambda url, config: "ThinkPad T14 giá 5tr cọc 1tr",
    )

    extract_calls = 0
    orig_extract_session = explainer_main.extract_session

    def spy_extract_session(store, session_id, client, model):
        nonlocal extract_calls
        extract_calls += 1
        return orig_extract_session(store, session_id, client, model)

    reextract_calls = 0
    orig_reextract = assessor_main._reextract

    def spy_reextract(store, session_id, config):
        nonlocal reextract_calls
        reextract_calls += 1
        return orig_reextract(store, session_id, config)

    monkeypatch.setattr(explainer_main, "extract_session", spy_extract_session)
    monkeypatch.setattr(assessor_main, "_reextract", spy_reextract)

    store = SessionStore(cfg)
    store.connect()
    try:
        sid = store.create_session()["id"]
        store.add_attachment(sid, "u1", "link.url", "url", text="https://example.com/item")

        mock_client = MockLlmClient(cfg, [ChatResult(content='{"deal_type": "electronics"}')])
        events = list(Assistant(cfg, store, client=mock_client)._refresh_case(sid, cfg))
        assert any(e.get("stage") == "extracting" for e in events)
        assert extract_calls == 1
        assert reextract_calls == 0
    finally:
        store.close()


def test_build_memory_caps_truncates_and_drops_orphaned_tools(tmp_path):
    cfg = _base_cfg(tmp_path)
    store = SessionStore(cfg)
    store.connect()
    try:
        sid = store.create_session()["id"]
        store.add_attachment(sid, "aid1", "chat.txt", "text", text="sample")

        for i in range(16):
            role = "user" if i % 2 == 0 else "assistant"
            store.add_message(sid, role, f"msg {i}")
        store.add_message(sid, "user", "check this")
        store.add_message(sid, "tool", "orphan", tool_name="web_search")
        store.add_message(
            sid,
            "assistant",
            "",
            tool_calls=[{"name": "web_search", "arguments": {"q": "x"}, "id": "c1"}],
        )
        store.add_message(sid, "tool", "a" * 2000, tool_name="web_search")

        mem = build_memory(store, sid)
        assert mem[0]["role"] == "system"
        assert "aid1" in mem[0]["content"]
        assert "analyze_content" not in mem[0]["content"]
        assert len(mem) <= 17

        saw_assistant_tool_calls = False
        tool_msgs = []
        for msg in mem:
            if msg["role"] == "assistant" and msg.get("tool_calls"):
                saw_assistant_tool_calls = True
            elif msg["role"] == "tool":
                assert saw_assistant_tool_calls
                tool_msgs.append(msg)
        assert len(tool_msgs) == 1
        assert len(tool_msgs[0]["content"]) <= 800
        assert all(m.get("content") != "orphan" for m in mem)
    finally:
        store.close()

    openai_msgs = wire_messages([
        {"role": "user", "content": "u"},
        {"role": "tool", "content": "orphan"},
    ])
    assert openai_msgs == [{"role": "user", "content": "u"}]
    assert wire_messages([{"role": "tool", "content": "orphan"}]) == []


def test_audio_vision_max_tokens(monkeypatch):
    cfg = load_config()
    monkeypatch.setenv("OPENROUTER_API_KEY", "sk-test-dummy")

    audio_payloads: list[dict] = []

    def fake_audio_post(url, *, json=None, **kwargs):
        audio_payloads.append(dict(json or {}))
        return SimpleNamespace(
            status_code=200,
            raise_for_status=lambda: None,
            json=lambda: {"choices": [{"message": {"content": "[left] bán laptop giá 5tr"}}]},
        )

    monkeypatch.setattr(intake_audio, "http_post", fake_audio_post)
    monkeypatch.setattr(intake_audio, "cache_get", lambda *a, **kw: None)
    monkeypatch.setattr(intake_audio, "cache_set", lambda *a, **kw: None)

    cfg.assistant.allow_web_search = True
    transcript = intake_audio.transcribe_audio(b"RIFF\x00\x00\x00\x00WAVEfmt ", "call.wav", cfg)
    assert "laptop" in transcript
    assert audio_payloads[-1]["max_tokens"] == 1000

    vision_payloads: list[dict] = []

    def fake_vision_post(url, *, json=None, **kwargs):
        vision_payloads.append(dict(json or {}))
        return SimpleNamespace(
            status_code=200,
            raise_for_status=lambda: None,
            json=lambda: {
                "choices": [
                    {
                        "message": {
                            "content": (
                                '{"item_detected":"laptop","visible_defects":[],'
                                '"angles_covered":["mặt trước"],"missing_angles":[],'
                                '"authenticity_flags":[],"condition_summary":"tốt"}'
                            )
                        }
                    }
                ]
            },
        )

    monkeypatch.setattr(vision_inspect, "http_post", fake_vision_post)
    tiny = np.zeros((16, 16, 3), dtype=np.uint8)
    ok, enc = cv2.imencode(".png", tiny)
    assert ok
    report = vision_inspect.inspect_product_image(enc.tobytes(), "", cfg)
    assert report["status"] == "ok"
    assert vision_payloads[-1]["max_tokens"] == 1000
