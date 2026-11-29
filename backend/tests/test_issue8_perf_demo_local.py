"""Offline tests for Issue #8: parallel case lookups + 8s timeout, local OCR fallback, and demo presets."""

from __future__ import annotations

import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import cv2
import numpy as np
import pytest
from fastapi.testclient import TestClient

import assessor.main as am
import demo.main as dm
import intake.main as im
from api.main import app
from core.config import Config
from extractor.schema import Fact, TransactionFacts
from intake.schema import OcrToken
from intake.vietqr import parse_vietqr
from store.main import SessionStore


def _fact(value: str, quote: str | None = None, source: str = "e1") -> Fact:
    return Fact(value=value, source=source, quote=quote or value)


def _setup_case(tmp_path, facts: TransactionFacts | None = None):
    cfg = Config()
    cfg.assistant.db_path = str(tmp_path / "sess.sqlite")
    cfg.assistant.allow_network = False
    store = SessionStore(cfg)
    store.connect()
    sid = store.create_session("test")["id"]
    store.add_attachment(sid, "e1", "chat.txt", "text", text="Bán ThinkPad T14 giá 5.200.000đ")
    if facts is not None:
        store.add_facts(sid, facts.based_on, facts.model_dump_json(), "m")
    return cfg, store, sid


# --------------------------------------------------------------------------- #
# 1. Parallel Case Lookups + Hard Timeout
# --------------------------------------------------------------------------- #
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

        monkeypatch.setattr(am, "_LIVE_LOOKUP_TIMEOUT", 2.0)
        monkeypatch.setattr(am, "_bank_account_reputation", slow_bank)
        monkeypatch.setattr(am, "check_market_price", slow_price)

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

        monkeypatch.setattr(am, "_LIVE_LOOKUP_TIMEOUT", 0.05)
        monkeypatch.setattr(am, "_bank_account_reputation", fast_bank)
        monkeypatch.setattr(am, "check_market_price", hung_price)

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

        monkeypatch.setattr(am, "_LIVE_LOOKUP_TIMEOUT", 0.05)
        monkeypatch.setattr(am, "_bank_account_reputation", hung_bank)
        monkeypatch.setattr(am, "check_market_price", lambda f, c: ([], []))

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


# --------------------------------------------------------------------------- #
# 2. Local Offline OCR Fallback Order
# --------------------------------------------------------------------------- #
def _png_bytes(width: int = 200, height: int = 100) -> bytes:
    img = np.full((height, width, 3), 240, dtype=np.uint8)
    ok, buf = cv2.imencode(".png", img)
    assert ok
    return buf.tobytes()


def test_run_ocr_fallback_order_rapidocr_tesseract_ollama_none(monkeypatch):
    raw = _png_bytes(200, 100)
    cfg = Config()
    cfg.assistant.allow_cloud_ocr = False
    cfg.assistant.backend = "openrouter"

    # 1) RapidOCR wins when available
    monkeypatch.setattr(
        im,
        "_rapidocr_tokens",
        lambda r, size: ([OcrToken("Cọc", (10, 10, 40, 20), 0.9), OcrToken("500k", (60, 10, 50, 20), 0.8)], 0.85),
    )
    monkeypatch.setattr(im, "_tesseract_tokens", lambda img, r, size: pytest.fail("should not fall back to tesseract"))
    monkeypatch.setattr(im, "_ollama_vision_ocr", lambda r, c: pytest.fail("should not fall back to ollama"))

    res1 = im._run_ocr(None, cfg, "light", raw)
    assert res1.engine == "rapidocr"
    assert res1.mean_confidence == pytest.approx(0.85)
    assert "Cọc 500k" in res1.text

    # 2) Tesseract runs when RapidOCR returns None
    monkeypatch.setattr(im, "_rapidocr_tokens", lambda r, size: None)
    monkeypatch.setattr(
        im,
        "_tesseract_tokens",
        lambda img, r, size: ([OcrToken("STK", (10, 20, 30, 15), 0.72)], 0.72),
    )
    res2 = im._run_ocr(None, cfg, "light", raw)
    assert res2.engine == "tesseract"
    assert res2.mean_confidence == pytest.approx(0.72)
    assert res2.text == "STK"

    # 3) Ollama Vision runs ONLY when backend == "ollama"
    monkeypatch.setattr(im, "_tesseract_tokens", lambda img, r, size: None)
    monkeypatch.setattr(im, "_ollama_vision_ocr", lambda r, c: "Chuyển khoản 1tr" if c.assistant.backend == "ollama" else None)

    res_non_ollama = im._run_ocr(None, cfg, "light", raw)
    assert res_non_ollama.engine is None

    cfg.assistant.backend = "ollama"
    res3 = im._run_ocr(None, cfg, "light", raw)
    assert res3.engine == "ollama_vision"
    assert res3.text == "Chuyển khoản 1tr"
    assert res3.mean_confidence is None

    # 4) None when all unavailable
    monkeypatch.setattr(im, "_ollama_vision_ocr", lambda r, c: None)
    res4 = im._run_ocr(None, cfg, "light", raw)
    assert res4.engine is None


def test_rapidocr_tokens_and_bboxes_rescale(monkeypatch):
    raw = _png_bytes(200, 100)

    class FakeRapidOCR:
        def __call__(self, img):
            return [
                [[[10, 20], [50, 20], [50, 40], [10, 40]], "Hello", 0.90],
                [[[60, 20], [100, 20], [100, 40], [60, 40]], "VietQR", 0.80],
            ], None

    monkeypatch.setattr(im, "_RAPID_OCR", None)
    monkeypatch.setitem(sys.modules, "rapidocr_onnxruntime", SimpleNamespace(RapidOCR=FakeRapidOCR))

    # Rescale 200x100 -> 1000x500 (5x)
    out = im._rapidocr_tokens(raw, (1000, 500))
    assert out is not None
    toks, med = out
    assert [t.text for t in toks] == ["Hello", "VietQR"]
    assert toks[0].bbox == (50, 100, 200, 100)
    assert toks[1].bbox == (300, 100, 200, 100)
    assert med == pytest.approx(0.85)


def test_tesseract_tokens_vie_fallback_and_ollama_gate(monkeypatch):
    raw = _png_bytes(100, 50)

    class FakeTesseractError(Exception):
        pass

    class FakeImageMod:
        @staticmethod
        def open(_bio):
            return SimpleNamespace(size=(100, 50))

    calls = []

    def fake_image_to_data(_img, lang="vie+eng", output_type=None):
        calls.append(lang)
        if lang == "vie+eng":
            raise FakeTesseractError("missing vie traineddata")
        return {
            "text": ["  ", "Cọc", "500k"],
            "conf": ["-1", "80", "90"],
            "left": [0, 10, 50],
            "top": [0, 5, 5],
            "width": [0, 30, 40],
            "height": [0, 12, 12],
        }

    fake_pytesseract = SimpleNamespace(
        TesseractError=FakeTesseractError,
        Output=SimpleNamespace(DICT="dict"),
        image_to_data=fake_image_to_data,
    )
    monkeypatch.setitem(sys.modules, "pytesseract", fake_pytesseract)
    monkeypatch.setitem(sys.modules, "PIL", SimpleNamespace(Image=FakeImageMod))
    monkeypatch.setitem(sys.modules, "PIL.Image", FakeImageMod)

    out = im._tesseract_tokens(None, raw, (200, 100))
    assert calls == ["vie+eng", "eng"]
    assert out is not None
    toks, med = out
    assert [t.text for t in toks] == ["Cọc", "500k"]
    assert toks[0].bbox == (20, 10, 60, 24)
    assert med == pytest.approx(0.85)

    # Ollama vision OCR gating
    cfg = Config()
    cfg.assistant.backend = "openrouter"
    assert im._ollama_vision_ocr(raw, cfg) is None

    import requests
    posted = []

    def fake_post(url, json=None, timeout=None):
        posted.append((url, json, timeout))
        return SimpleNamespace(
            raise_for_status=lambda: None,
            json=lambda: {"message": {"content": "  STK 190000008888  "}},
        )

    monkeypatch.setattr(requests, "post", fake_post)
    cfg.assistant.backend = "ollama"
    cfg.assistant.vision_model = "llama3.2-vision"
    assert im._ollama_vision_ocr(raw, cfg) == "STK 190000008888"
    assert posted[0][0].endswith("/api/chat")
    assert "think" not in posted[0][1]

    cfg.assistant.vision_model = "qwen3.5:4b"
    assert im._ollama_vision_ocr(raw, cfg) == "STK 190000008888"
    assert posted[-1][1]["think"] is False


# --------------------------------------------------------------------------- #
# 3. Requirements split check
# --------------------------------------------------------------------------- #
def test_requirements_local_and_railway_split():
    backend_dir = Path(__file__).resolve().parent.parent
    safeguard_dir = backend_dir.parent
    local_req = (backend_dir / "requirements-local.txt").read_text(encoding="utf-8")
    railway_req = (safeguard_dir / "requirements.txt").read_text(encoding="utf-8")

    assert "rapidocr-onnxruntime" in local_req
    assert "pytesseract" in local_req
    assert "rapidocr" not in railway_req.lower()
    assert "pytesseract" not in railway_req.lower()


# --------------------------------------------------------------------------- #
# 4. Demo Assets & Endpoints
# --------------------------------------------------------------------------- #
def test_demo_assets_exist_and_vietqr_decodes():
    qr_path = dm.ASSETS_DIR / "thinkpad_vietqr_trap.png"
    prod_path = dm.ASSETS_DIR / "thinkpad_product_sample.png"
    wav_path = dm.ASSETS_DIR / "hotel_scam_call.wav"

    assert qr_path.is_file()
    assert prod_path.is_file()
    assert wav_path.is_file()
    assert wav_path.stat().st_size < 150 * 1024

    img = cv2.imread(str(qr_path))
    assert img is not None
    decoded, _pts, _ = cv2.QRCodeDetector().detectAndDecode(img)
    parsed = parse_vietqr(decoded)
    assert parsed is not None
    assert parsed["bank_bin"] == "970407"
    assert parsed["account_number"] == "190000008888"
    assert parsed["amount_vnd"] == 5000000


def test_demo_endpoints_seed_all_presets_offline_and_404(tmp_path, monkeypatch):
    cfg = Config()
    cfg.assistant.db_path = str(tmp_path / "demo.sqlite")
    cfg.assistant.allow_network = False
    cfg.assistant.allow_cloud_ocr = False
    cfg.assistant.backend = "openrouter"
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    monkeypatch.delenv("DATALAB_API_KEY", raising=False)
    monkeypatch.setattr(dm.settings_store, "effective", lambda: cfg)
    monkeypatch.setattr(dm, "MEDIA_DIR", tmp_path / "media")

    def _open_store():
        s = SessionStore(cfg)
        s.connect()
        return s

    monkeypatch.setattr(dm, "open_session_store", _open_store)

    client = TestClient(app)

    r_list = client.get("/demo/presets")
    assert r_list.status_code == 200
    presets = r_list.json()
    assert [p["id"] for p in presets] == ["thinkpad_trap", "hotel_call", "legit_shop"]

    r_404 = client.post("/demo/seed/unknown_preset")
    assert r_404.status_code == 404

    expected_counts = {"thinkpad_trap": 3, "hotel_call": 2, "legit_shop": 1}
    for preset, exp_count in expected_counts.items():
        r = client.post(f"/demo/seed/{preset}")
        assert r.status_code == 200
        body = r.json()
        assert body["preset"] == preset
        assert body["attachments"] == exp_count
        assert body["id"]

        st = _open_store()
        try:
            atts = st.get_attachments(body["id"])
            assert len(atts) == exp_count
        finally:
            st.close()

    # Also test run_extract=True offline (no LLM key -> still assesses cleanly)
    r_ex = client.post("/demo/seed/thinkpad_trap?run_extract=true")
    assert r_ex.status_code == 200
    ex_body = r_ex.json()
    assert ex_body["preset"] == "thinkpad_trap"
    assert "verdict" in ex_body and "score" in ex_body


def test_copilot_fallback_uses_seller_evidence_when_product_is_none():
    from assessor.copilot import build_verification_kit

    # facts is None -> stays generic "Giao dịch đồ cũ"
    kit_no_facts = build_verification_kit(
        None, ["facts_not_extracted"], [], [], evidence_texts=["[left] Bán ThinkPad T14 giá 5tr"]
    )
    assert kit_no_facts.category_label == "Giao dịch đồ cũ"

    # facts extracted with product=None -> skips [right] lines, picks ThinkPad from [left]
    facts_no_prod = TransactionFacts(deal_type="electronics", product=None, based_on=["e1"])
    kit_from_left = build_verification_kit(
        facts_no_prod,
        ["product"],
        [],
        [],
        evidence_texts=["[right] Em muốn tìm MacBook hoặc iPhone\n[left] Bên shop còn ThinkPad X1 Carbon"],
    )
    assert kit_from_left.category_label == "Laptop / ThinkPad"

    # product_vision detects generic Laptop + ThinkPad in [left] -> upgrades to Laptop / ThinkPad
    kit_upgrade = build_verification_kit(
        facts_no_prod,
        ["product"],
        [],
        [{"status": "ok", "item_detected": "Laptop màu đen bị trầy"}],
        evidence_texts=["[left] Bán ThinkPad T14 Gen 2 zin"],
    )
    assert kit_upgrade.category_label == "Laptop / ThinkPad"


# --------------------------------------------------------------------------- #
# 5. Ollama Diagnostics, Thinking-Model Toggle & Model Discovery
# --------------------------------------------------------------------------- #
def test_format_client_error_diagnostics():
    import requests
    from investigator.client import _format_client_error

    resp_404 = SimpleNamespace(
        status_code=404,
        text='{"error":"model \'llama3.1\' not found"}',
        json=lambda: {"error": "model 'llama3.1' not found"},
    )
    err_404 = _format_client_error(
        requests.HTTPError("404 Client Error", response=resp_404),
        backend="ollama",
        model="llama3.1",
        base_url="http://localhost:11434",
        timeout=60.0,
    )
    assert "404" in err_404
    assert "HTTPError" in err_404
    assert "ollama pull llama3.1" in err_404

    err_conn = _format_client_error(
        requests.ConnectionError("refused"),
        backend="ollama",
        model="qwen3.5:4b",
        base_url="http://localhost:11434",
        timeout=60.0,
    )
    assert "ConnectionError" in err_conn
    assert "ollama serve" in err_conn
    assert "http://localhost:11434" in err_conn

    err_timeout = _format_client_error(
        requests.Timeout("timed out"),
        backend="ollama",
        model="qwen3.5:4b",
        base_url="http://localhost:11434",
        timeout=45.0,
    )
    assert "Timeout" in err_timeout
    assert "45s" in err_timeout
    assert "ollama/qwen3.5:4b" in err_timeout


def test_ollama_payload_disables_thinking_for_thinking_models():
    from investigator.client import LlmClient

    cfg = Config()
    cfg.assistant.backend = "ollama"
    cfg.assistant.model = "qwen3.5:4b"
    payload_qwen3 = LlmClient(cfg)._ollama_payload([{"role": "user", "content": "hi"}], None, None, stream=False)
    assert payload_qwen3["think"] is False

    cfg.assistant.model = "llama3.1"
    payload_llama = LlmClient(cfg)._ollama_payload([{"role": "user", "content": "hi"}], None, None, stream=False)
    assert "think" not in payload_llama


def test_settings_ollama_models_endpoint(monkeypatch):
    import requests
    import investigator.main as inv_main

    cfg = Config()
    cfg.assistant.backend = "ollama"
    cfg.assistant.base_url = "http://localhost:11434"
    monkeypatch.setattr(inv_main.settings_store, "effective", lambda: cfg)

    monkeypatch.setattr(
        requests,
        "get",
        lambda url, timeout=2.0: SimpleNamespace(
            status_code=200,
            json=lambda: {
                "models": [
                    {"name": "nomic-embed-text:latest"},
                    {"name": "qwen3.5:4b"},
                ]
            },
        ),
    )
    client = TestClient(app)
    r_ok = client.get("/settings/ollama-models")
    assert r_ok.status_code == 200
    body_ok = r_ok.json()
    assert body_ok["reachable"] is True
    assert body_ok["models"] == ["nomic-embed-text:latest", "qwen3.5:4b"]
    assert body_ok["recommended_model"] == "qwen3.5:4b"
    assert body_ok["recommended_vision_model"] == "qwen3.5:4b"

    def _raise_conn(*_a, **_kw):
        raise requests.ConnectionError("offline")

    monkeypatch.setattr(requests, "get", _raise_conn)
    r_off = client.get("/settings/ollama-models")
    assert r_off.status_code == 200
    body_off = r_off.json()
    assert body_off["reachable"] is False
    assert body_off["models"] == []
    assert body_off["recommended_model"] is None
    assert body_off["recommended_vision_model"] is None
