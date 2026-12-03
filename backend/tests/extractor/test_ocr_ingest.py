"""Tests for the intelligent OCR ingest.

Most run on the BASE install: every new helper takes plain Python inputs (token lists, floats,
synthetic artifacts), so we exercise reading-order, sender attribution, confidence filtering +
propagation, QR merge, and graceful degradation without opencv. A few end-to-end image
tests are gated on the ``ocr`` extra via ``importorskip``.
"""

from __future__ import annotations

import pytest

from common.config import load_config
from common.schema import Category, Finding, Severity
from common.schema import EmailArtifact, SourceType, UrlItem
from roles.extractor import intake as ocr_ingest


# --------------------------------------------------------------------------- #
# Layout: reading order + sender attribution (pure, base)
# --------------------------------------------------------------------------- #
def _tok(text, x, y, w=60, h=22, conf=0.9):
    from common.schema import OcrToken
    return OcrToken(text=text, bbox=(x, y, w, h), conf=conf)


def test_reading_order_reconstructs_lines():
    from roles.extractor.ocr_layout import reading_order
    toks = [_tok("world", 120, 100), _tok("Hello", 30, 102), _tok("second", 30, 160)]
    assert reading_order(toks) == "Hello world\nsecond"


def test_sender_hint_prefers_header_handle_then_phone():
    from roles.extractor.ocr_layout import sender_hint
    # header at top (y small), body below
    handle_hdr = [_tok("@scam_support", 40, 10), _tok("xin chào", 30, 400)]
    assert sender_hint(handle_hdr, 800) == "@scam_support"
    phone_hdr = [_tok("+84 912 345 678", 40, 12), _tok("tin nhắn", 30, 400)]
    assert sender_hint(phone_hdr, 800) == "+84 912 345 678"
    # nothing in the header region
    assert sender_hint([_tok("body", 30, 700)], 800) is None


def test_pipeline_damps_low_ocr_and_flags():
    from roles.guardrail.rules import _apply_ocr_confidence
    art = EmailArtifact(artifact_id="x", image_sha256="abc", ocr_confidence=0.2, source_type=SourceType.CHAT)
    findings = [Finding(id="F", analyzer="t", category=Category.URL, severity=Severity.HIGH,
                        title="t", description="d", confidence=1.0)]
    _apply_ocr_confidence(art, findings, load_config())
    assert findings[0].confidence < 1.0                     # HIGH finding de-weighted
    assert any(f.id == "OCR_LOW_CONFIDENCE" for f in findings)


def test_pipeline_leaves_non_ocr_untouched():
    from roles.guardrail.rules import _apply_ocr_confidence
    art = EmailArtifact(artifact_id="x")  # email/text/url -> image_sha256 is None
    findings = [Finding(id="F", analyzer="t", category=Category.URL, severity=Severity.HIGH,
                        title="t", description="d", confidence=1.0)]
    _apply_ocr_confidence(art, findings, load_config())
    assert findings[0].confidence == 1.0 and len(findings) == 1


# --------------------------------------------------------------------------- #
# QR decoding merge + SCAM_QR_URL (pure, base — bypasses cv2 with synthetic strings)
# --------------------------------------------------------------------------- #
def test_qr_urls_merged_as_source_qr():
    art = ocr_ingest.ingest_text("xin chào", SourceType.CHAT)
    ocr_ingest._merge_qr_urls(art, ["https://pagar.evil-qr.co/x", "no es una url"])
    qr = [u for u in art.urls if u.source == "qr"]
    assert any("evil-qr.co" in (u.host or "") for u in qr)
    assert any("QR" in w for w in art.parse_warnings)


def test_scam_qr_finding_fires():
    from roles.guardrail.scam_patterns import ScamPatternsAnalyzer
    art = EmailArtifact(artifact_id="x", source_type=SourceType.CHAT, body_text="escanea",
                        urls=[UrlItem(href="https://q.evil.co/pay", source="qr", host="q.evil.co", scheme="https")])
    ids = {f.id for f in ScamPatternsAnalyzer().analyze(art, load_config())}
    assert "SCAM_QR_URL" in ids


# --------------------------------------------------------------------------- #
# Fuzzy correction still validated + graceful degradation + round-trip (base)
# --------------------------------------------------------------------------- #
def test_fuzzy_correction_validates_registrable():
    urls = ocr_ingest.extract_entities("rnicrosoft.c0m y paypa1.com")["urls"]
    assert any("microsoft.com" in u for u in urls)  # rn->m, digit-TLD fix, resolves to a domain
    assert any("paypal.com" in u for u in urls)


def test_ingest_image_no_engine_raises():
    cfg = load_config()
    cfg.assistant.allow_cloud_ocr = False
    with pytest.raises(RuntimeError):
        ocr_ingest.ingest_image(b"\x89PNG\r\n\x1a\n not-a-real-image", SourceType.CHAT, cfg)


def test_ocr_artifact_round_trip_new_fields():
    art = ocr_ingest._artifact_from_text(
        "visit paypa1.com now", SourceType.CHAT, image_sha256="abc",
        ocr_engine="datalab", ocr_confidence=0.82, ocr_theme="dark", sender="@scammer")
    assert art.ocr_theme == "dark" and art.sender_hint == "@scammer"
    assert EmailArtifact.model_validate_json(art.model_dump_json()) == art


# --------------------------------------------------------------------------- #
# Image-dependent (gated on the `ocr` extra)
# --------------------------------------------------------------------------- #
def test_preprocess_detects_dark_theme():
    np = pytest.importorskip("numpy")
    cv2 = pytest.importorskip("cv2")
    dark = np.full((200, 300), 20, dtype=np.uint8)   # near-black image
    ok, buf = cv2.imencode(".png", dark)
    assert ok
    _out, theme = ocr_ingest._preprocess(buf.tobytes(), load_config())
    assert theme == "dark"


# -- chat-bubble sides --------------------------------------------------------
def _chat_tokens():
    W = 1000  # noqa: N806 — image width the bboxes live in
    return W, [
        _tok("21:03", 440, 20, w=120),                       # centred status/time
        _tok("Shop", 120, 100), _tok("MacBook", 190, 100, w=120),   # left: other party
        _tok("cọc", 120, 140), _tok("trước", 190, 140), _tok("2tr", 260, 140),
        _tok("ok", 860, 200, w=80),                          # right: uploader
        _tok("Hôm nay", 430, 260, w=140),                    # centred day separator
        _tok("STK", 120, 320), _tok("0123456789", 190, 320, w=200),
    ]


def test_chat_turns_split_by_side_and_merge_consecutive_lines():
    from roles.extractor.ocr_layout import chat_turns

    W, toks = _chat_tokens()
    assert chat_turns(toks, W) == [
        ("center", "21:03"),
        ("left", "Shop MacBook\ncọc trước 2tr"),
        ("right", "ok"),
        ("center", "Hôm nay"),
        ("left", "STK 0123456789"),
    ]
    assert chat_turns(toks, None) == []  # no width -> no guess


def test_ingest_image_fills_turns(monkeypatch):
    W, toks = _chat_tokens()
    cfg = load_config()
    cfg.ocr.preprocess = False
    cfg.ocr.enable_qr = False
    cfg.assistant.allow_network = cfg.assistant.allow_cloud_ocr = True
    monkeypatch.setenv("DATALAB_API_KEY", "k")
    monkeypatch.setattr(ocr_ingest, "_datalab_tokens", lambda raw, size: toks)
    monkeypatch.setattr(ocr_ingest, "_image_size", lambda image, data: (W, 800))
    art = ocr_ingest.ingest_image(b"fake-png", SourceType.CHAT, cfg)
    assert [(t.side, t.text) for t in art.turns][1:3] == [("left", "Shop MacBook\ncọc trước 2tr"),
                                                          ("right", "ok")]
    assert "cọc trước 2tr" in art.body_text  # detectors still see the plain reading-order text


# --------------------------------------------------------------------------- #
# Datalab cloud OCR: opt-in gate + JSON block parsing (no network)
# --------------------------------------------------------------------------- #
def test_datalab_only_runs_with_network_permission_and_key(monkeypatch):
    sent = []
    monkeypatch.setattr(ocr_ingest, "_datalab_tokens", lambda raw, size: sent.append(raw) or [_tok("hi", 0, 0)])
    cfg = load_config()
    monkeypatch.setenv("DATALAB_API_KEY", "k")
    for net, cloud in ((False, False), (True, False), (False, True)):
        cfg.assistant.allow_network, cfg.assistant.allow_cloud_ocr = net, cloud
        assert ocr_ingest._run_ocr(b"img", cfg, "light", b"img").engine is None
    monkeypatch.delenv("DATALAB_API_KEY")
    cfg.assistant.allow_network = cfg.assistant.allow_cloud_ocr = True
    assert ocr_ingest._run_ocr(b"img", cfg, "light", b"img").engine is None
    assert sent == []  # nothing left the machine without both opt-ins and a key
    monkeypatch.setenv("DATALAB_API_KEY", "k")
    assert ocr_ingest._run_ocr(b"img", cfg, "light", b"img").engine == "datalab"
    assert sent == [b"img"]


def test_datalab_blocks_flatten_strip_html_and_rescale():
    doc = {"children": [{"block_type": "Page", "bbox": [0, 0, 500, 1000], "children": [
        {"block_type": "PageHeader", "html": "", "bbox": [0, 0, 500, 40]},
        {"block_type": "Picture", "html": '<p class="img-text">Three smiling women</p>', "bbox": [0, 40, 500, 90]},
        {"block_type": "Text", "html": "<p>Cọc trước <b>500k</b> &amp; ship</p>", "bbox": [300, 100, 480, 140]},
        {"block_type": "ListGroup", "bbox": [20, 200, 200, 300], "children": [
            {"block_type": "ListItem", "html": "<li>stk 0123</li>", "bbox": [20, 200, 200, 240]}]},
    ]}]}
    toks = ocr_ingest._datalab_blocks(doc, (1000, 2000))  # image is 2x the page space
    assert [t.text for t in toks] == ["Cọc trước 500k & ship", "stk 0123"]
    assert toks[0].bbox == (600, 200, 360, 80) and toks[0].conf is None


def test_datalab_works_when_called_from_async_endpoint(monkeypatch):
    import asyncio
    import sys
    from types import SimpleNamespace as NS

    class Client:
        def __init__(self, api_key):
            pass

        def convert(self, file_path, options):
            try:
                asyncio.get_running_loop()
            except RuntimeError:
                return NS(json={"children": [{"bbox": [0, 0, 10, 10], "children": [
                    {"html": "<p>cọc trc 40</p>", "bbox": [1, 1, 5, 5]}]}]})
            raise RuntimeError("DatalabClient cannot run inside an active event loop")

    monkeypatch.setitem(sys.modules, "datalab_sdk", NS(DatalabClient=Client, ConvertOptions=lambda **kw: kw))

    async def endpoint():
        return ocr_ingest._datalab_tokens(b"img", (10, 10))

    assert [t.text for t in asyncio.run(endpoint())] == ["cọc trc 40"]


def test_header_line_with_digits_is_not_a_phone():
    from roles.extractor.intake import _merge_sender, ingest_text
    art = ingest_text("hello")
    _merge_sender(art, "13PRO MAX 128/256/512 GÓP Bao Nợ Xấu")
    _merge_sender(art, "0902 673 608")
    assert art.phones == ["0902 673 608"]


def test_addresses_from_pins_and_street_lines_not_from_buyer_or_prices():
    from roles.extractor.intake import extract_addresses
    assert extract_addresses("📍 171 Đăng Văn Bi\n(Phường Thủ Đức, TP Hồ Chí Minh mới)\n⌚ Cập nhật") == [
        "171 Đăng Văn Bi, Phường Thủ Đức, TP Hồ Chí Minh mới"]
    assert extract_addresses("Bio GOP 0đ - Bao Nợ Xấu 171 Đặng Văn Bi, Trường Thọ, Thủ Đức, Tphcm Giới tính Nam") == [
        "171 Đặng Văn Bi, Trường Thọ, Thủ Đức, Tphcm"]
    assert extract_addresses("📍 Thành phố Thủ Đức, Tp Hồ Chí Minh 🔗 Chia sẻ") == ["Thành phố Thủ Đức, Tp Hồ Chí Minh"]
    assert extract_addresses("Địa chỉ: 45/2B Nguyễn Trãi, P.3, Q.5, TP.HCM") == ["45/2B Nguyễn Trãi, P.3, Q.5, TP.HCM"]
    for none in ("Bán 2 máy, HCM", "Giá 9tr8, ship toàn quốc, HCM", "13PRO MAX 128/256/512 GÓP", "[right] em ở 12 Lê Lợi, Q1, HCM"):
        assert extract_addresses(none) == []


def test_only_real_phone_shapes_count_as_phones():
    from roles.extractor.intake import extract_entities
    assert extract_entities("0355-62599-90108 STK 0123456789012")["phones"] == []
    assert extract_entities("gọi 0902.673.608 hoặc +84 902 673 608, tổng đài 1900 1234")["phones"] == [
        "0902.673.608", "+84 902 673 608", "1900 1234"]


def test_a_pasted_link_brings_its_page_text_into_the_analysis(monkeypatch):
    from common.config import Config
    from detectors import web_live as W
    html = ("<html><head><title>Bán iPhone 13 &amp; phụ kiện</title><meta property='og:description' content='Giá 9.900.000đ'>"
            "<script>var x=1</script></head><body><div>Liên hệ 0902673608</div><p>Hồ sơ xấu   đưa trước 4tr3</p></body></html>")
    monkeypatch.setattr(W.WebLiveAnalyzer, "_safe_fetch", lambda self, h, c: (h, html, None))
    cfg = Config()
    cfg.web_live.allow_network = cfg.assistant.allow_network = False
    assert W.page_text("https://x.vn/a", cfg) is None
    cfg.assistant.allow_network = True
    assert W.page_text("https://x.vn/a", cfg) == "Bán iPhone 13 & phụ kiện\nGiá 9.900.000đ\nLiên hệ 0902673608\nHồ sơ xấu đưa trước 4tr3"


def test_chotot_profile_is_read_rendered_and_never_trusts_placeholder_zero_counts(monkeypatch):
    from common.config import Config
    from detectors import web_live as W
    html = ("<title>Trang cá nhân của Shop Táo</title><div>Shop Táo</div><div>Người theo dõi: 0</div>"
            "<div>Đã tham gia: 1 năm 8 tháng</div><div>Tất cả tin đăng ( 0 )</div>"
            "<div>Tin đang hoạt động ( 0 ) Đã bán ( 0 )</div><div>Chưa có đánh giá</div>" + "<p>Cửa hàng 171 Đặng Văn Bi</p>" * 8)
    monkeypatch.setattr(W.WebLiveAnalyzer, "_safe_fetch", lambda self, h, c: (h, html, None))
    rendered = "Title: Shop Táo\n\nMarkdown Content:\nNgười theo dõi: 353\n\nTất cả tin đăng (54)\n"
    monkeypatch.setattr(W, "_jina_raw", lambda h, c: rendered if "chotot" in h else None)
    cfg = Config(); cfg.assistant.allow_network = True
    assert W.page_text("https://www.chotot.com/user/ShopTao", cfg) == "Shop Táo\nNgười theo dõi: 353\nTất cả tin đăng (54)"
    monkeypatch.setattr(W, "_jina_raw", lambda h, c: None)
    text = W.page_text("https://www.chotot.com/user/ShopTao", cfg) or ""
    assert "Đã tham gia: 1 năm 8 tháng" in text and "( 0 )" not in text and "Người theo dõi" not in text
    assert "Người theo dõi: 0" in (W.page_text("https://x.vn/user/a", cfg) or "")


def test_a_script_only_page_is_read_through_the_reader(monkeypatch):
    from common.config import Config
    from detectors import web_live as W
    md = ("Title: Swandor Cam Ranh\n\nURL Source: https://agoda.com/x\n\nMarkdown Content:\n"
          "![logo](https://cdn/x.svg)\n[Chỗ ở](https://agoda.com/)\n\n12\n\nLô D13, Đại lộ Nguyễn Tất Thành, Nha Trang\n")
    monkeypatch.setattr(W.WebLiveAnalyzer, "_safe_fetch", lambda self, h, c: (h, "<div id='spa'></div>", None))
    monkeypatch.setattr(W.WebLiveAnalyzer, "_safe_resolve", lambda self, h: ["1.1.1.1"])
    monkeypatch.setattr(W.requests, "get", lambda *a, **k: type("R", (), {"status_code": 200, "text": md})())
    cfg = Config(); cfg.assistant.allow_network = True
    assert W.page_text("https://agoda.com/x", cfg) == "Swandor Cam Ranh\nChỗ ở\nLô D13, Đại lộ Nguyễn Tất Thành, Nha Trang"


def test_page_text_keeps_outbound_links_but_not_own_or_common_sites(monkeypatch):
    from common.config import Config
    from detectors import web_live as W
    html = ("<title>Shop đồng hồ</title><p>" + "Đồng hồ chính hãng giá tốt. " * 10 + "</p>"
            "<a href='/cart'>Giỏ</a><a href='https://shop.vn/a'>A</a>"
            "<a href='https://www.facebook.com/shop'>FB</a>"
            "<a href='https://pay-vietcombank.xyz/login?x=1'>Thanh toán</a>"
            "<form action='http://45.9.1.2/collect'></form>"
            "<a href='https://sub.pay-vietcombank.xyz/b'>B</a>")
    monkeypatch.setattr(W.WebLiveAnalyzer, "_safe_fetch", lambda self, h, c: (h, html, None))
    cfg = Config(); cfg.assistant.allow_network = True
    text = W.page_text("https://shop.vn/p", cfg)
    assert text.endswith("Liên kết ra ngoài trong trang:\nhttps://pay-vietcombank.xyz/login?x=1\nhttp://45.9.1.2/collect")
    assert len(W.page_links("https://a.vn", [f"https://s{i}.com" for i in range(9)])) == 5
