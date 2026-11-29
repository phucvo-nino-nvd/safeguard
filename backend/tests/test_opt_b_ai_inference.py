"""Issue #15 tests: AI inference routing, tiering, vision compression, memory cleanup, and provider compatibility."""

from __future__ import annotations

import base64
from pathlib import Path
from types import SimpleNamespace

import cv2
import numpy as np

import assessor.main as assessor_main
from core import settings_store as S
from core.config import load_config
from detectors import judge as detector_judge
from detectors import vision_inspect
from extractor import main as extractor_main
from intake import audio as intake_audio
from investigator import client as llm_client_mod
from investigator import main as investigator_main
from investigator.client import (
    LlmClient,
    MockLlmClient,
    _openai_attach_images,
    _openai_tool_messages,
)
from investigator.main import Assistant, _vision_attachments
from investigator.schema import ChatResult
from store import main as store_main
from store.main import SessionStore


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
        vision_model="llama3.2-vision",
        extract_model="google/gemini-2.5-flash",
    )
    client = LlmClient(cfg)
    assert client._model_for(["img"]) == "google/gemini-2.5-flash"
    assert client._model_for(None, model_override="google/gemini-2.5-flash") == "google/gemini-2.5-flash"

    msgs = [{"role": "user", "content": "hi"}]
    assert client._openai_payload(msgs, None, None, False, max_tokens=None)["max_tokens"] == 1600
    assert client._openai_payload(msgs, None, None, False, max_tokens=1400)["max_tokens"] == 1400
    assert client._ollama_payload(msgs, None, None, False, max_tokens=1400)["options"]["num_predict"] == 1400

    mock_client = MockLlmClient(cfg, [ChatResult(content='{"deal_type": "electronics"}')])
    facts = extractor_main.extract(
        {"e1": "bán laptop giá 5tr"},
        mock_client,
        model="google/gemini-2.5-flash",
    )
    assert facts.deal_type == "electronics"
    assert mock_client.last_model == "google/gemini-2.5-flash"
    assert mock_client.last_max_tokens == 1400


def test_demo_titled_session_skips_llm_title_and_openrouter_title_uses_tier(tmp_path):
    cfg = _base_cfg(tmp_path, backend="mock")
    store = SessionStore(cfg)
    store.connect()
    try:
        sid = store.create_session("Demo 1", titled=True)["id"]
        store.add_attachment(sid, "e1", "chat.txt", "text", text="[left] bán laptop giá 5tr")

        mock_client = MockLlmClient(
            cfg,
            [ChatResult(content='{"deal_type":"other"}'), ChatResult(content="Trả lời")],
        )
        events = list(Assistant(cfg, store, client=mock_client).run(sid, "Tóm tắt"))
        assert any(e["type"] == "done" for e in events)
        assert mock_client.calls == 2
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


def test_vision_attachments_compress_detect_mime_and_skip_text_followups(tmp_path, monkeypatch):
    media_dir = tmp_path / "media"
    media_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(store_main, "MEDIA_DIR", media_dir)

    cfg = _base_cfg(tmp_path, backend="openrouter")
    monkeypatch.setattr(S, "CONFIG", cfg)
    monkeypatch.setattr(S, "effective", lambda: S.CONFIG)

    rng = np.random.default_rng(42)
    img_arr = rng.integers(0, 256, (1400, 1800, 3), dtype=np.uint8)
    ok, enc = cv2.imencode(".jpg", img_arr, [int(cv2.IMWRITE_JPEG_QUALITY), 95])
    assert ok
    jpg_bytes = enc.tobytes()

    img_path = media_dir / "laptop.jpg"
    img_path.write_bytes(jpg_bytes)

    attached = _openai_attach_images(
        [{"role": "user", "content": "hi"}],
        [base64.b64encode(jpg_bytes).decode("ascii")],
    )
    assert attached[0]["content"][1]["image_url"]["url"].startswith("data:image/jpeg;base64,")

    store = SessionStore(cfg)
    store.connect()
    prev_allow_vision = S.CONFIG.assistant.allow_vision
    S.CONFIG.assistant.allow_vision = True
    try:
        sid = store.create_session()["id"]
        store.add_attachment(
            sid,
            "img1",
            "laptop.jpg",
            "image",
            bytes_ref=str(img_path),
            text="[left] bán laptop",
        )

        first = _vision_attachments(store, sid, user_msg="kiểm tra")
        assert len(first) == 1
        comp_bytes = base64.b64decode(first[0]["image_b64"])
        assert len(comp_bytes) < len(jpg_bytes)
        decoded = cv2.imdecode(np.frombuffer(comp_bytes, np.uint8), cv2.IMREAD_COLOR)
        assert decoded is not None
        assert max(decoded.shape[:2]) <= 1280

        store.add_message(sid, "assistant", "đã xem")
        assert _vision_attachments(store, sid, user_msg="cọc 1tr có sao không?") == []

        visual_followup = _vision_attachments(store, sid, user_msg="nhìn ảnh có vết trầy xước không?")
        assert len(visual_followup) == 1
    finally:
        S.CONFIG.assistant.allow_vision = prev_allow_vision
        store.close()


def test_hydrate_unread_urls_prevents_double_extract_in_same_turn(tmp_path, monkeypatch):
    cfg = _base_cfg(
        tmp_path,
        backend="mock",
        allow_network=True,
        allow_web_search=False,
    )
    cfg.web_live.allow_network = False

    monkeypatch.setattr(
        "detectors.analyzers.web_live.page_text",
        lambda url, config: "ThinkPad T14 giá 5tr cọc 1tr",
    )

    extract_calls = 0
    orig_extract_session = investigator_main.extract_session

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

    monkeypatch.setattr(investigator_main, "extract_session", spy_extract_session)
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

        mem = store.build_memory(sid)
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

    openai_msgs = _openai_tool_messages([
        {"role": "user", "content": "u"},
        {"role": "tool", "content": "orphan"},
    ])
    assert openai_msgs == [{"role": "user", "content": "u"}]
    assert llm_client_mod._openai_tool_messages([{"role": "tool", "content": "orphan"}]) == []


def test_judge_think_false_and_audio_vision_max_tokens(monkeypatch):
    judge_payloads: list[dict] = []

    def fake_judge_post(url, *, json=None, **kwargs):
        judge_payloads.append(dict(json or {}))
        return SimpleNamespace(
            raise_for_status=lambda: None,
            json=lambda: {"response": '{"p_ai": 0.2, "phishing_intent": 0.1, "reasoning": "ok"}'},
        )

    monkeypatch.setattr(detector_judge, "http_post", fake_judge_post)

    cfg = load_config()
    cfg.llm_judge.backend = "ollama"
    cfg.llm_judge.model = "qwen3.5:4b"
    assert detector_judge.judge("Email content to check for AI style.", cfg) is not None
    assert judge_payloads[-1].get("think") is False

    cfg.llm_judge.model = "llama3.1"
    assert detector_judge.judge("Email content to check for AI style.", cfg) is not None
    assert "think" not in judge_payloads[-1]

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

    cfg.assistant.allow_network = True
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
