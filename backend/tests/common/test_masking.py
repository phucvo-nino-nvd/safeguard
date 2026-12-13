from common.config import load_config
from common.masking import Masker
from common.llm import LlmClient, _unmask_stream
from common.schema import ChatResult


def test_masks_vietnamese_pii_and_keeps_signals():
    text = ("STK 0123456789012 VCB, sdt 0912.345.678 hoặc +84 987654321, mail a.b@gmail.com, "
            "mã OTP là 482913, thẻ 4111 1111 1111 1111, giá 15.000.000đ, hotline 1900 545 413, "
            "link https://shopee.vn/product/12345678?uid=0912345678&ref=fb")
    out = Masker().mask(text)
    for raw in ("0123456789012", "0912.345.678", "987654321", "a.b@gmail.com", "482913", "4111 1111", "uid=0912345678"):
        assert raw not in out
    for kept in ("15.000.000đ", "1900 545 413", "https://shopee.vn/product/", "VCB", "ref=[QUERY_"):
        assert kept in out


def test_unmask_round_trip_and_same_value_same_token():
    m = Masker()
    masked = m.mask("chuyển 0123456789012 rồi gửi lại 0123456789012")
    assert masked.count("[NUMBER_1]") == 2
    assert m.unmask(masked) == "chuyển 0123456789012 rồi gửi lại 0123456789012"
    assert m.unmask("[PHONE_9] lạ") == "[PHONE_9] lạ"


def test_client_sends_masked_and_returns_unmasked(monkeypatch):
    cfg = load_config()
    cfg.assistant.backend = "openrouter"
    monkeypatch.setenv("OPENROUTER_API_KEY", "k")
    sent = {}

    def fake(self, messages, images, tools, json_schema=None, **_):
        sent["messages"] = messages
        return ChatResult(content='{"quote": "STK [NUMBER_1]"}',
                          tool_calls=[{"name": "web_search", "arguments": {"q": "[PHONE_1]"}}])

    monkeypatch.setattr(LlmClient, "chat_unmasked", fake)
    res = LlmClient(cfg).chat([{"role": "system", "content": "sys"},
                               {"role": "user", "content": "STK 0123456789012, gọi 0912345678"}])
    wire = str(sent["messages"])
    assert "0123456789012" not in wire and "0912345678" not in wire and "[NUMBER_1]" in wire
    assert "masked" in sent["messages"][0]["content"]
    assert res.content == '{"quote": "STK 0123456789012"}'
    assert res.tool_calls[0]["arguments"]["q"] == "0912345678"


def test_stream_unmasks_tokens_split_across_chunks():
    m = Masker()
    m.mask("gọi 0912345678")
    chunks = [("token", "Số [PHO"), ("token", "NE_1] là"), ("token", " của người bán"), ("done", ChatResult(content="Số [PHONE_1]"))]
    out = list(_unmask_stream(iter(chunks), m))
    assert "".join(p for k, p in out if k == "token") == "Số 0912345678 là của người bán"
    assert out[-1][1].content == "Số 0912345678"


def test_unmask_restores_email_inside_url_query_and_stops():
    m = Masker()
    text = "vào https://pay.example.vn/login?ref=a.b@example.com&id=42"
    masked = m.mask(text)
    assert "a.b@example.com" not in masked and m.unmask(masked) == text
    for literal in ("STK 12345678 https://shop.example.org/?v=[NUMBER_1]",
                    "a@example.org https://shop.example.org/?v=[EMAIL_1]"):
        other = Masker()
        assert other.unmask(other.mask(literal)) == literal
    path = Masker().mask("https://x.example.vn/u/a@b.com/p")
    assert "a@b.com" not in path
