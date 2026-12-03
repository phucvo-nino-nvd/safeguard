"""Tests for Issue #14 (Option A cost & ops hardening): persistent caches, fallbacks, WAL/indexes, pruning, 413, demo lock, rate limit, healthz."""

from __future__ import annotations

import struct
import zlib
from contextlib import contextmanager
from types import SimpleNamespace

from fastapi.testclient import TestClient

from common import settings_store as S
from common.config import load_config


def _mini_png(w: int = 16, h: int = 16) -> bytes:
    raw = b"".join(b"\x00" + b"\xff\xff\xff" * w for _ in range(h))
    chunk = lambda t, d: struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)  # noqa: E731
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(raw))
        + chunk(b"IEND", b"")
    )


@contextmanager
def _temp_settings(tmp_path, name: str = "app", **assistant_overrides):
    a = S.CONFIG.assistant
    orig_vals = {
        "db_path": a.db_path,
        "settings_path": a.settings_path,
        "allow_network": a.allow_network,
        "allow_cloud_ocr": a.allow_cloud_ocr,
        "max_upload_bytes": a.max_upload_bytes,
    }
    a.db_path = str(tmp_path / f"{name}.sqlite")
    a.settings_path = str(tmp_path / f"{name}_settings.json")
    for k, v in assistant_overrides.items():
        setattr(a, k, v)
    S.reload()
    try:
        yield S.effective()
    finally:
        for k, v in orig_vals.items():
            setattr(a, k, v)
        S.reload()


# --------------------------------------------------------------------------- #
# 1. OCR & Audio SHA-256 persistent cache
# --------------------------------------------------------------------------- #
def test_ocr_and_audio_sha256_persistent_cache(tmp_path, monkeypatch):
    from roles.extractor import audio as intake_audio
    from roles.extractor import intake as intake_main
    from common.schema import OcrToken, SourceType

    cfg = load_config()
    cfg.assistant.db_path = str(tmp_path / "cache.sqlite")
    cfg.assistant.allow_network = True
    cfg.assistant.allow_cloud_ocr = True
    cfg.ocr.preprocess = False
    cfg.ocr.enable_qr = False

    monkeypatch.setenv("DATALAB_API_KEY", "k")
    monkeypatch.setenv("OPENROUTER_API_KEY", "k")

    ocr_calls = 0

    def fake_datalab(raw, size):
        nonlocal ocr_calls
        ocr_calls += 1
        return [OcrToken(text="Cọc trước 500k giữ máy", bbox=(10, 10, 120, 20), conf=0.95)]

    monkeypatch.setattr(intake_main, "_image_size", lambda image, data: (200, 100))
    monkeypatch.setattr(intake_main, "_datalab_tokens", fake_datalab)

    png = _mini_png()
    art1 = intake_main.ingest_image(png, SourceType.CHAT, cfg)
    art2 = intake_main.ingest_image(png, SourceType.CHAT, cfg)

    assert ocr_calls == 1
    assert art1.ocr_engine == "datalab"
    assert art2.ocr_engine == "datalab"
    assert art2.body_text == art1.body_text
    assert "Cọc trước 500k giữ máy" in art2.body_text

    # Audio STT SHA-256 cache
    post_calls = 0

    def fake_http_post(url, **kwargs):
        nonlocal post_calls
        post_calls += 1
        return SimpleNamespace(
            status_code=200,
            raise_for_status=lambda: None,
            json=lambda: {"choices": [{"message": {"content": "Cọc ngay 1tr"}}]},
        )

    monkeypatch.setattr(intake_audio, "http_post", fake_http_post)
    wav = b"RIFF\x24\x00\x00\x00WAVEfmt " + b"\x00" * 32

    t1 = intake_audio.transcribe_audio(wav, "call.wav", cfg)
    cfg.assistant.allow_network = False  # second call must hit disk cache offline
    t2 = intake_audio.transcribe_audio(wav, "call.wav", cfg)

    assert post_calls == 1
    assert t1 == "Cọc ngay 1tr"
    assert t2 == "Cọc ngay 1tr"


# --------------------------------------------------------------------------- #
# 2. Web search & Google Places caching with normalized queries
# --------------------------------------------------------------------------- #
def test_web_search_and_places_caching_normalized(tmp_path, monkeypatch):
    from detectors import live_intel
    from detectors.web_live import WebLiveAnalyzer
    from detectors.websearch import web_search

    cfg = load_config()
    cfg.assistant.db_path = str(tmp_path / "ws.sqlite")
    cfg.assistant.web_search_provider = "duckduckgo"
    cfg.assistant.searxng_url = ""

    sample_html = (
        '<div class="result">'
        '<a class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fexample.com%2Ft14">'
        "ThinkPad T14 Review</a>"
        '<a class="result__snippet">Reliable laptop store check</a>'
        "</div>"
    )
    fetch_calls = 0

    def fake_safe_fetch(self, url, web_cfg):
        nonlocal fetch_calls
        fetch_calls += 1
        return url, sample_html, None

    monkeypatch.setattr(WebLiveAnalyzer, "_safe_fetch", fake_safe_fetch)

    r1 = web_search("thinkpad t14", cfg)
    r2 = web_search("  ThinkPad   T14 ", cfg)

    assert fetch_calls == 1
    assert len(r1) == 1
    assert r1 == r2
    assert r1[0]["url"] == "https://example.com/t14"

    # Places cache
    live_intel._places.clear()
    monkeypatch.setenv("GOOGLE_PLACE_API_KEY", "k")
    place_calls = 0

    def fake_place_post(url, **kwargs):
        nonlocal place_calls
        place_calls += 1
        return SimpleNamespace(
            status_code=200,
            raise_for_status=lambda: None,
            json=lambda: {"places": [{"id": "p1", "displayName": {"text": "334 Nguyễn Trãi"}}]},
        )

    monkeypatch.setattr(live_intel, "http_post", fake_place_post)
    try:
        p1 = live_intel.place_search("334  Nguyễn Trãi")
        p2 = live_intel.place_search("334 nguyễn trãi")
        assert place_calls == 1
        assert p1 == p2
        assert p1[0] == "ok"
    finally:
        live_intel._places.clear()


# --------------------------------------------------------------------------- #
# 3. Datalab failure falls back gracefully & skip_cloud_ocr
# --------------------------------------------------------------------------- #
def test_datalab_failure_falls_back_gracefully_and_skip_cloud_ocr(tmp_path, monkeypatch):
    from api.router import app
    from roles.extractor import intake as intake_main
    from common.schema import SourceType
    from store import main as store_main

    cfg = load_config()
    cfg.assistant.db_path = str(tmp_path / "ocr_fallback.sqlite")
    cfg.assistant.allow_network = True
    cfg.assistant.allow_cloud_ocr = True
    cfg.ocr.preprocess = False
    cfg.ocr.enable_qr = False

    monkeypatch.setenv("DATALAB_API_KEY", "k")
    media_dir = tmp_path / "media"
    monkeypatch.setattr(store_main, "MEDIA_DIR", media_dir)
    monkeypatch.setattr(intake_main, "MEDIA_DIR", media_dir)
    monkeypatch.setattr(intake_main, "_preprocess", lambda data, c: (data, "light"))
    monkeypatch.setattr(intake_main, "_decode_qr", lambda data, c: [])
    monkeypatch.setattr(intake_main, "_image_size", lambda image, data: (200, 100))
    monkeypatch.setattr(intake_main, "_rapidocr_tokens", lambda raw, size: None)
    monkeypatch.setattr(intake_main, "_tesseract_tokens", lambda image, raw, size: None)
    monkeypatch.setattr(intake_main, "_ollama_vision_ocr", lambda raw, c: None)

    datalab_calls = 0

    def failing_datalab(raw, size):
        nonlocal datalab_calls
        datalab_calls += 1
        raise RuntimeError("HTTP 429 quota")

    monkeypatch.setattr(intake_main, "_datalab_tokens", failing_datalab)

    png = _mini_png()
    art = intake_main.ingest_image(png, SourceType.CHAT, cfg)
    assert art.ocr_engine == "datalab_fallback"
    assert any("Datalab" in w or "fallback" in w for w in art.parse_warnings)
    assert datalab_calls == 1

    art_skip = intake_main.ingest_image(png, SourceType.CHAT, cfg, skip_cloud_ocr=True)
    assert art_skip.ocr_engine == "skipped_product"
    assert datalab_calls == 1  # _datalab_tokens was NOT invoked

    with _temp_settings(tmp_path, "ev_fallback", allow_network=True, allow_cloud_ocr=True):
        client = TestClient(app)
        sid = client.post("/assistant/sessions").json()["id"]
        resp = client.post(
            f"/cases/{sid}/evidence",
            files={"file": ("shot.png", png, "image/png")},
        )
        assert resp.status_code == 200
        assert resp.json()["kind"] == "image"


# --------------------------------------------------------------------------- #
# 4. SQLite WAL mode & ThreatIntelStore retains idx_ind_kind across connects
# --------------------------------------------------------------------------- #
def test_sqlite_wal_and_threat_intel_retains_idx_ind_kind(tmp_path):
    from common.threat_feeds import ThreatIntelStore
    from store.main import SessionStore

    cfg = load_config()
    cfg.assistant.db_path = str(tmp_path / "sess.sqlite")
    cfg.threat_intel.db_path = str(tmp_path / "intel.sqlite")

    sess = SessionStore(cfg)
    try:
        sconn = sess.connect()
        assert sconn.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"
        att_indexes = {
            r[0]
            for r in sconn.execute(
                "SELECT name FROM sqlite_master WHERE type='index' AND tbl_name IN ('attachments', 'sessions')"
            ).fetchall()
        }
        assert {"idx_att_session_art", "idx_att_bytes_ref", "idx_sess_updated"} <= att_indexes
    finally:
        sess.close()

    intel = ThreatIntelStore(cfg)
    try:
        iconn = intel.connect()
        assert iconn.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"
        idxs1 = {
            r[0]
            for r in iconn.execute(
                "SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='indicators'"
            ).fetchall()
        }
        assert "idx_ind_kind" in idxs1
    finally:
        intel.close()

    # Re-open via a second connect() and verify idx_ind_kind is still present
    intel2 = ThreatIntelStore(cfg)
    try:
        iconn2 = intel2.connect()
        idxs2 = {
            r[0]
            for r in iconn2.execute(
                "SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='indicators'"
            ).fetchall()
        }
        assert "idx_ind_kind" in idxs2
    finally:
        intel2.close()


# --------------------------------------------------------------------------- #
# 5. prune_old_sessions, safe _drop_unused, and cleanup_orphan_media
# --------------------------------------------------------------------------- #
def test_prune_old_sessions_and_safe_drop_unused(tmp_path, monkeypatch):
    from store import main as store_main
    from store.main import SessionStore, cleanup_orphan_media

    media_dir = tmp_path / "media"
    media_dir.mkdir()
    monkeypatch.setattr(store_main, "MEDIA_DIR", media_dir)

    with _temp_settings(tmp_path, "prune") as cfg:
        store = SessionStore(cfg)
        try:
            conn = store.connect()
            sids = [store.create_session(f"S{i}")["id"] for i in range(5)]

            inside_img = media_dir / "a.img"
            inside_img.write_bytes(b"img-data")
            outside_secret = tmp_path / "outside.txt"
            outside_secret.write_bytes(b"do-not-delete")

            store.add_attachment(sids[0], "art0", "a.png", "image", bytes_ref=str(inside_img))
            store.add_attachment(sids[1], "art1", "b.txt", "text", bytes_ref=str(outside_secret))

            for idx, sid in enumerate(sids):
                conn.execute(
                    "UPDATE sessions SET updated=? WHERE id=?",
                    (f"2026-01-01T00:00:0{idx + 1}Z", sid),
                )
            conn.commit()

            deleted = store.prune_old_sessions(max_sessions=3)
            assert deleted == 2

            remaining = {s["id"] for s in store.list_sessions()}
            assert remaining == set(sids[2:])
            assert not inside_img.exists()
            assert outside_secret.exists()

            orphan = media_dir / "orphan.img"
            orphan.write_bytes(b"stale-orphan")
            removed = cleanup_orphan_media(min_age_seconds=0.0)
            assert removed >= 1
            assert not orphan.exists()
        finally:
            store.close()


# --------------------------------------------------------------------------- #
# 6. Chunked upload limit returns 413 on oversized files
# --------------------------------------------------------------------------- #
def test_chunked_upload_returns_413_on_oversized_file(tmp_path, monkeypatch):
    from api.router import app
    from roles.extractor import intake as intake_main

    monkeypatch.setattr(intake_main, "MAX_UPLOAD", 64)
    with _temp_settings(tmp_path, "upload413", max_upload_bytes=64):
        client = TestClient(app)
        sid = client.post("/assistant/sessions").json()["id"]
        oversized = b"x" * 200

        r_scan = client.post("/scan/image", files={"file": ("big.png", oversized, "image/png")})
        assert r_scan.status_code == 413

        r_ev = client.post(
            f"/cases/{sid}/evidence",
            files={"file": ("big.png", oversized, "image/png")},
        )
        assert r_ev.status_code == 413


# --------------------------------------------------------------------------- #
# 7. Demo settings lock blocks PATCH /settings and POST /feeds/update
# --------------------------------------------------------------------------- #
def test_demo_settings_lock_blocks_patch_and_feeds_update(tmp_path, monkeypatch):
    from api.router import app

    monkeypatch.setenv("DEMO_LOCK_GLOBAL_SETTINGS", "true")
    with _temp_settings(tmp_path, "demolock"):
        client = TestClient(app)

        st = client.get("/assistant/status")
        assert st.status_code == 200
        assert st.json()["settings_locked"] is True

        r_patch = client.patch("/settings", json={"allow_network": True})
        assert r_patch.status_code == 403

        r_feeds = client.post("/feeds/update")
        assert r_feeds.status_code == 403


# --------------------------------------------------------------------------- #
# 8. Rate limiter unit & middleware 429
# --------------------------------------------------------------------------- #
def test_rate_limiter_unit_and_middleware_429(tmp_path, monkeypatch):
    from api import router as api_main
    from common.runtime import SlidingWindowRateLimiter

    limiter = SlidingWindowRateLimiter(rpm=2)
    assert limiter.allow("1.2.3.4", bypass_pytest=False) == (True, 0)
    assert limiter.allow("1.2.3.4", bypass_pytest=False) == (True, 0)
    allowed, retry = limiter.allow("1.2.3.4", bypass_pytest=False)
    assert allowed is False
    assert retry >= 1

    monkeypatch.delenv("PYTEST_CURRENT_TEST", raising=False)
    monkeypatch.setenv("RATE_LIMIT_RPM", "1")
    api_main._rate_limiter.reset()
    try:
        with _temp_settings(tmp_path, "ratelimit"):
            client = TestClient(api_main.app)
            r1 = client.post("/extract", json={"session_id": "nonexistent"})
            assert r1.status_code != 429

            r2 = client.post("/extract", json={"session_id": "nonexistent"})
            assert r2.status_code == 429
            assert int(r2.headers["Retry-After"]) >= 1
    finally:
        api_main._rate_limiter.reset()


# --------------------------------------------------------------------------- #
# 9. /healthz reports DB ok
# --------------------------------------------------------------------------- #
def test_healthz_reports_db_ok(tmp_path, monkeypatch):
    from api.router import app

    with _temp_settings(tmp_path, "healthz"):
        client = TestClient(app)
        resp = client.get("/healthz")
        assert resp.status_code == 200
        body = resp.json()
        assert body["status"] == "ok"
        assert body["db"] == "ok"
