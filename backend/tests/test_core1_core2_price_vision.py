"""Unit and integration tests for Core #1 (market_price) and Core #2 (AI Vision)."""

from __future__ import annotations

import hashlib
from pathlib import Path

from fastapi.testclient import TestClient

import roles.guardrail.main as am
import detectors.market_price as mp
import detectors.vision_inspect as vi
import roles.extractor.intake as im
from api.router import app
from common.config import Config
from detectors.threat_intel import ThreatIntelAnalyzer
from roles.guardrail.rules import detect_transaction
from common.schema import Severity
from common.schema import Fact, TransactionFacts
from common.schema import EmailArtifact, SourceType
from store.main import SessionStore


def F(value: str, quote: str | None = None, source: str = "e1") -> Fact:  # noqa: N802
    return Fact(value=value, source=source, quote=quote or value)


def _case(tmp_path: Path, facts: TransactionFacts | None = None, texts=("Bán iPhone 13",)):
    cfg = Config()
    cfg.assistant.db_path = str(tmp_path / "s.sqlite")
    st = SessionStore(cfg)
    st.connect()
    sid = st.create_session()["id"]
    for i, t in enumerate(texts, 1):
        st.add_attachment(sid, f"e{i}", f"f{i}.txt", "text", text=t)
    if facts is not None:
        st.add_facts(sid, facts.based_on, facts.model_dump_json(), "m")
    return cfg, st, sid


# --------------------------------------------------------------------------- #
# Core #1: market_price
# --------------------------------------------------------------------------- #
def test_clean_product_name_and_build_queries():
    cleaned = mp._clean_product_name("Cần bán iPhone 13 Pro 128GB đẹp 99% fullbox giá 12tr5")
    assert "iPhone 13 Pro 128GB" in cleaned
    assert "bán" not in cleaned.lower()
    assert "12tr5" not in cleaned.lower()
    assert len(mp._clean_product_name("x " * 50)) <= 60

    q_elec = mp.build_queries("Cần bán MacBook Air M1 like new 12tr", "electronics")
    assert q_elec == ["MacBook Air M1 cũ giá bao nhiêu", "mua bán MacBook Air M1 cũ"]

    q_lodg = mp.build_queries("Homestay Đà Lạt View", "lodging")
    assert q_lodg == ["giá phòng Homestay Đà Lạt View 1 đêm", "đặt phòng Homestay Đà Lạt View giá bao nhiêu"]


def test_extract_vnd_amounts_filters_context_and_overlap():
    assert mp.extract_vnd_amounts("Giá 12tr5 hoặc 12.500.000đ") == [12_500_000, 12_500_000]
    assert mp.extract_vnd_amounts("Bán 12.500.000d không bớt") == [12_500_000]  # no double-parse
    assert mp.extract_vnd_amounts("Chỉ 850k hoặc 1200000 vnd") == [850_000, 1_200_000]
    assert mp.extract_vnd_amounts("iPhone 13 cũ giá 10tr hoặc 11 củ") == [10_000_000, 11_000_000]

    # Exclude installment/deposit cues, resolution, years, and phone numbers
    noisy = (
        "Màn hình 4k, 2k, 8k năm 2024 gọi 090.123.4567 "
        "trả góp 2tr, đưa trước 3tr, đặt cọc 500k, giá bán thẳng 14tr"
    )
    assert mp.extract_vnd_amounts(noisy) == [14_000_000]


def test_extract_price_samples_accessory_outlier_and_median():
    results = [
        {"title": "Thay pin iPhone 13 chính hãng", "url": "https://a.vn/1", "snippet": "Giá 650k"},
        {"title": "Ốp lưng iPhone 13 đẹp", "url": "https://a.vn/2", "snippet": "150k"},
        {"title": "Thu cũ đổi mới iPhone 13", "url": "https://a.vn/3", "snippet": "13tr"},
        {"title": "iPhone 13 128GB cũ", "url": "https://b.vn/1", "snippet": "Giá từ 9.500.000đ đến 10.500.000đ, tặng cáp 300k"},
        {"title": "iPhone 13 128GB cũ", "url": "https://b.vn/1", "snippet": "Duplicate URL 20tr"},
        {"title": "Bán iPhone 13 cũ zin", "url": "https://c.vn/1", "snippet": "Giá 10tr và 11tr"},
        {"title": "Tin ảo giá trên trời", "url": "https://d.vn/1", "snippet": "Giá 600.000.000đ"},
    ]
    samples = mp.extract_price_samples(results, asking_price_vnd=10_000_000, deal_type="electronics")
    assert len(samples) == 2
    assert samples[0]["price_vnd"] == 10_000_000  # 300k outlier dropped (<500k when asking > 2M)
    assert samples[1]["price_vnd"] == 10_500_000

    # Lodging keeps < 500k prices
    lodging = mp.extract_price_samples(
        [{"title": "Homestay Đà Lạt", "url": "https://h.vn/1", "snippet": "Giá phòng 450k/đêm"}],
        asking_price_vnd=2_500_000,
        deal_type="lodging",
    )
    assert len(lodging) == 1 and lodging[0]["price_vnd"] == 450_000


def test_market_price_thresholds_and_not_checked_bookkeeping(tmp_path, monkeypatch):
    facts = TransactionFacts(
        product=F("iPhone 13 128GB"),
        asking_price=F("5tr", "5.000.000đ"),
        asking_price_vnd=5_000_000,
        payment_method=F("chuyển khoản"),
        seller_name=F("An"),
        based_on=["e1"],
    )

    # 1. allow_network=False -> not_checked, stays in assessment.not_checked
    cfg, st, sid = _case(tmp_path, facts)
    cfg.assistant.allow_network = False
    a_off = am.assess_case(st, sid, cfg)
    assert "market_price" in a_off.not_checked
    assert any(c.check == "market_price" and c.status == "not_checked" for c in a_off.checks)

    # 2. Too low (<= -40%) -> HIGH + removed from not_checked
    cfg.assistant.allow_network = True
    cfg.assistant.allow_web_search = True
    monkeypatch.setattr(
        mp,
        "web_search",
        lambda q, c: [
            {"title": "iPhone 13 cũ", "url": f"https://s{i}.vn", "snippet": f"Giá {p}"}
            for i, p in enumerate(["10tr", "10tr", "10tr"])
        ],
    )
    a_high = am.assess_case(st, sid, cfg)
    assert "market_price" not in a_high.not_checked
    high_f = next(f for f in a_high.findings if f.id == "TXN_PRICE_TOO_LOW")
    assert high_f.severity == Severity.HIGH
    assert any(c.check == "market_price" and c.status == "hit" for c in a_high.checks)

    # 3. Below market (-40% < diff <= -25%) -> MEDIUM + removed from not_checked
    facts_med = facts.model_copy(update={"asking_price_vnd": 7_000_000, "asking_price": F("7tr")})
    st.add_facts(sid, ["e1"], facts_med.model_dump_json(), "m")
    a_med = am.assess_case(st, sid, cfg)
    assert "market_price" not in a_med.not_checked
    med_f = next(f for f in a_med.findings if f.id == "TXN_PRICE_BELOW_MARKET")
    assert med_f.severity == Severity.MEDIUM

    # 4. Reasonable price -> ok with deal range + removed from not_checked
    facts_ok = facts.model_copy(update={"asking_price_vnd": 9_500_000, "asking_price": F("9tr5")})
    st.add_facts(sid, ["e1"], facts_ok.model_dump_json(), "m")
    a_ok = am.assess_case(st, sid, cfg)
    assert "market_price" not in a_ok.not_checked
    assert not any(f.id in ("TXN_PRICE_TOO_LOW", "TXN_PRICE_BELOW_MARKET") for f in a_ok.findings)
    ok_chk = next(c for c in a_ok.checks if c.check == "market_price")
    assert ok_chk.status == "ok" and "Gợi ý deal:" in (ok_chk.detail or "")

    # 5. < 2 samples -> miss + removed from not_checked
    monkeypatch.setattr(
        mp,
        "web_search",
        lambda q, c: [{"title": "iPhone 13 cũ", "url": "https://onlyone.vn", "snippet": "10tr"}],
    )
    a_miss = am.assess_case(st, sid, cfg)
    assert "market_price" not in a_miss.not_checked
    assert any(c.check == "market_price" and c.status == "miss" for c in a_miss.checks)


# --------------------------------------------------------------------------- #
# Core #2: vision_inspect & cross-check
# --------------------------------------------------------------------------- #
def test_vision_inspect_env_fenced_json_errors_and_cache(monkeypatch):
    vi._cache.clear()
    cfg = Config()
    raw = b"\x89PNG\r\n\x1a\nfakepng"
    sha = hashlib.sha256(raw).hexdigest()

    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    res_no_key = vi.inspect_product_image(raw, sha, cfg)
    assert res_no_key["status"] == "not_checked"

    monkeypatch.setenv("OPENROUTER_API_KEY", "test-key")
    calls = []

    class Resp:
        def __init__(self, status_code, payload):
            self.status_code = status_code
            self._payload = payload

        def raise_for_status(self):
            if self.status_code >= 400:
                raise RuntimeError(f"HTTP {self.status_code}")

        def json(self):
            return self._payload

    # Fenced JSON -> ok + cached
    fenced = (
        "```json\n"
        '{"item_detected": "iPhone 13", "visible_defects": ["trầy nhẹ viền"], '
        '"angles_covered": ["mặt lưng"], "missing_angles": ["màn hình bật"], '
        '"authenticity_flags": [], "condition_summary": "Máy có vết trầy nhẹ"}'
        "\n```"
    )
    monkeypatch.setattr(
        vi.requests,
        "post",
        lambda *a, **kw: calls.append(1) or Resp(200, {"choices": [{"message": {"content": fenced}}]}),
    )
    ok1 = vi.inspect_product_image(raw, sha, cfg)
    ok2 = vi.inspect_product_image(raw, sha, cfg)
    assert ok1["status"] == "ok" and ok1["item_detected"] == "iPhone 13"
    assert ok1["visible_defects"] == ["trầy nhẹ viền"]
    assert ok2 is ok1 and len(calls) == 1  # sha256 TTL cache hit

    # HTTP 429 -> tool_error (not cached)
    sha2 = "sha_429"
    monkeypatch.setattr(vi.requests, "post", lambda *a, **kw: Resp(429, {}))
    assert vi.inspect_product_image(raw, sha2, cfg)["status"] == "tool_error"

    # Malformed JSON -> tool_error (not cached)
    monkeypatch.setattr(
        vi.requests,
        "post",
        lambda *a, **kw: Resp(200, {"choices": [{"message": {"content": "not json at all"}}]}),
    )
    assert vi.inspect_product_image(raw, "sha_bad_json", cfg)["status"] == "tool_error"


def test_intake_privacy_guard_product_false_vs_true(tmp_path, monkeypatch):
    cfg = Config()
    cfg.assistant.db_path = str(tmp_path / "s.sqlite")
    cfg.assistant.allow_network = True
    st = SessionStore(cfg)
    st.connect()
    sid = st.create_session()["id"]
    st.close()

    def _store():
        s = SessionStore(cfg)
        s.connect()
        return s

    monkeypatch.setattr(im, "open_session_store", _store)
    monkeypatch.setattr(im.settings_store, "effective", lambda: cfg)
    monkeypatch.setattr(im, "MEDIA_DIR", tmp_path / "media")
    monkeypatch.setattr(
        im,
        "ingest_image",
        lambda raw, src, c: EmailArtifact(
            artifact_id=hashlib.sha256(raw).hexdigest()[:16],
            source_format="image",
            source_type=SourceType.CHAT,
            image_sha256=hashlib.sha256(raw).hexdigest(),
        ),
    )

    rev_calls, vis_calls = [], []
    monkeypatch.setattr(im, "reverse_image", lambda raw, sha: rev_calls.append(sha) or ("no_match", None, []))
    monkeypatch.setattr(
        im,
        "inspect_product_image",
        lambda raw, sha, c: vis_calls.append(sha) or {"status": "ok", "item_detected": "MacBook", "authenticity_flags": []},
    )

    client = TestClient(app)
    r_chat = client.post(
        f"/cases/{sid}/evidence",
        files={"file": ("chat.png", b"\x89PNG\r\n\x1a\nchat", "image/png")},
        data={"product": "false"},
    )
    assert r_chat.status_code == 200
    assert rev_calls == [] and vis_calls == []

    r_prod = client.post(
        f"/cases/{sid}/evidence",
        files={"file": ("prod.png", b"\x89PNG\r\n\x1a\nprod", "image/png")},
        data={"product": "true"},
    )
    assert r_prod.status_code == 200
    assert len(rev_calls) == 1 and len(vis_calls) == 1


def test_threat_intel_image_vision_scoring():
    art_defects = EmailArtifact(
        artifact_id="a1",
        product_photo=True,
        product_vision={
            "status": "ok",
            "item_detected": "iPhone 13",
            "visible_defects": ["trầy viền", "cấn góc"],
            "missing_angles": ["mặt trước"],
            "authenticity_flags": [],
            "condition_summary": "Có trầy xước nhẹ",
        },
    )
    fs = ThreatIntelAnalyzer()._image_vision(art_defects)
    assert [f.id for f in fs] == ["INTEL_PRODUCT_VISION"]
    assert fs[0].severity == Severity.INFO

    art_stock = EmailArtifact(
        artifact_id="a2",
        product_photo=True,
        product_vision={
            "status": "ok",
            "item_detected": "iPhone 13",
            "visible_defects": [],
            "missing_angles": [],
            "authenticity_flags": ["ảnh studio nền trắng"],
            "condition_summary": "Ảnh quảng cáo",
        },
    )
    fs_stock = ThreatIntelAnalyzer()._image_vision(art_stock)
    assert [f.id for f in fs_stock] == ["INTEL_PRODUCT_VISION", "IMAGE_STOCK_SUSPECT"]
    assert fs_stock[1].severity == Severity.MEDIUM


def test_visual_mismatch_rules_and_assessor_integration(tmp_path, monkeypatch):
    # 1. Mint claim vs visible defects -> IMAGE_VISUAL_MISMATCH (MEDIUM)
    facts_mint = TransactionFacts(
        product=F("iPhone 13 128GB", source="e1"),
        seller_claims=[F("đẹp 99%", "máy đẹp 99% không trầy xước", source="e1")],
        based_on=["e1"],
    )
    vis_defect = [{
        "status": "ok",
        "item_detected": "iPhone 13",
        "visible_defects": ["trầy sâu cạnh viền", "nứt kính camera"],
        "condition_summary": "Có vết nứt kính camera",
        "_source": "e2",
    }]
    fs1 = detect_transaction(facts_mint, product_visions=vis_defect)
    m1 = next(f for f in fs1 if f.id == "IMAGE_VISUAL_MISMATCH")
    assert m1.severity == Severity.MEDIUM
    assert {c["source"] for c in m1.evidence["facts"]} == {"e1", "e2"}

    # 2. Brand mismatch -> IMAGE_VISUAL_MISMATCH (MEDIUM)
    facts_brand = TransactionFacts(product=F("iPhone 14 Pro", source="e1"), based_on=["e1"])
    vis_brand = [{
        "status": "ok",
        "item_detected": "Samsung Galaxy S23 Ultra",
        "visible_defects": [],
        "_source": "e2",
    }]
    fs2 = detect_transaction(facts_brand, product_visions=vis_brand)
    assert any(f.id == "IMAGE_VISUAL_MISMATCH" and f.severity == Severity.MEDIUM for f in fs2)

    # 3. Matching item & no mint contradiction -> zero mismatch
    facts_ok = TransactionFacts(
        product=F("iPhone 13 128GB", source="e1"),
        seller_claims=[F("máy dùng kỹ", source="e1")],
        based_on=["e1"],
    )
    vis_ok = [{
        "status": "ok",
        "item_detected": "iPhone 13 màu xanh",
        "visible_defects": ["trầy nhẹ viền"],
        "_source": "e2",
    }]
    assert not any(f.id == "IMAGE_VISUAL_MISMATCH" for f in detect_transaction(facts_ok, product_visions=vis_ok))

    # 4. End-to-end assess_case updates product_vision check to 'hit' on IMAGE_VISUAL_MISMATCH
    cfg, st, sid = _case(tmp_path, facts_mint, texts=("Bán iPhone 13 đẹp 99% không trầy xước",))
    cfg.assistant.allow_network = False
    img_art = EmailArtifact(
        artifact_id="e2",
        source_format="image",
        source_type=SourceType.CHAT,
        product_photo=True,
        product_vision=vis_defect[0],
    )
    st.add_attachment(sid, "e2", "photo.png", "image", text="", artifact_json=img_art.model_dump_json())
    st.add_facts(sid, ["e1", "e2"], facts_mint.model_copy(update={"based_on": ["e1", "e2"]}).model_dump_json(), "m")

    assessment = am.assess_case(st, sid, cfg)
    assert any(f.id == "IMAGE_VISUAL_MISMATCH" for f in assessment.findings)
    pv_check = next(c for c in assessment.checks if c.check == "product_vision")
    assert pv_check.status == "hit"
    assert "Nhược điểm:" in (pv_check.detail or "")
