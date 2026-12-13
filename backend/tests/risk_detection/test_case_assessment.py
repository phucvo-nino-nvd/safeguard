from __future__ import annotations

from fastapi.testclient import TestClient

import phases.risk_detection.main as am
from api.router import app
from common.config import Config
from common.schema import Fact, TransactionFacts
from common.store.main import SessionStore


def F(value, quote=None, source="e1"):  # noqa: N802
    return Fact(value=value, source=source, quote=quote or value)


def _case(tmp_path, facts=None, texts=("Bán MacBook Air M1, giá 12tr",)):
    cfg = Config()
    cfg.assistant.db_path = str(tmp_path / "s.sqlite")
    st = SessionStore(cfg)
    st.connect()
    sid = st.create_session()["id"]
    for i, t in enumerate(texts, 1):
        st.add_attachment(sid, f"e{i}", f"f{i}.txt", "text", text=t)
    if facts is not None:
        st.add_facts(sid, facts.model_dump_json())
    return cfg, st, sid


def test_no_extraction_is_verification_required_not_safe(tmp_path):
    cfg, st, sid = _case(tmp_path)
    a = am.assess_case(st, sid, cfg)
    assert a.verdict is None
    assert a.missing == ["facts_not_extracted"] and a.facts_version is None
    assert a.not_checked


def test_facts_the_evidence_does_not_state_are_listed_as_missing(tmp_path):
    cfg, st, sid = _case(tmp_path, TransactionFacts(product=F("MacBook Air M1"), based_on=["e1"]))
    a = am.assess_case(st, sid, cfg)
    assert "payment_method" in a.missing and "product" not in a.missing


def test_known_facts_leave_nothing_missing(tmp_path):
    facts = TransactionFacts(product=F("MacBook Air M1"), asking_price=F("12tr"), asking_price_vnd=12_000_000,
                             payment_method=F("gặp trực tiếp", "gặp trực tiếp xem máy rồi trả tiền"),
                             seller_name=F("Bình"), based_on=["e1"])
    cfg, st, sid = _case(tmp_path, facts)
    a = am.assess_case(st, sid, cfg)
    assert a.missing == [] and not a.facts_stale


def test_new_evidence_after_extraction_makes_it_stale(tmp_path):
    facts = TransactionFacts(product=F("MacBook Air M1"), asking_price=F("12tr"),
                             payment_method=F("gặp trực tiếp"), seller_name=F("Bình"), based_on=["e1"])
    cfg, st, sid = _case(tmp_path, facts, texts=("Bán MacBook", "ảnh máy"))
    a = am.assess_case(st, sid, cfg)
    assert a.facts_stale


def test_same_cue_on_two_screenshots_counts_once(tmp_path):
    text = "Mẹ ơi con đây, đổi số mới. Chuyển khoản gấp 5.000.000đ trước 22h, đừng nói với bố."
    cfg, st, sid = _case(tmp_path, texts=(text, text))
    ids = [f.finding_id for f in am.assess_case(st, sid, cfg).reasons]
    assert ids and len(ids) == len(set(ids))


def test_endpoint(tmp_path, monkeypatch):
    cfg, st, sid = _case(tmp_path)
    st.close()

    monkeypatch.setattr("common.config.effective", lambda: cfg)
    api = TestClient(app)
    assert api.get("/assess/nope").status_code == 404
    body = api.get(f"/assess/{sid}").json()
    assert body["verdict"] is None and body["missing"] == ["facts_not_extracted"]


def test_stream_endpoint_reports_stages_then_the_case(tmp_path, monkeypatch):
    import json as _json

    cfg, st, sid = _case(tmp_path)
    st.close()

    monkeypatch.setattr("common.config.effective", lambda: cfg)
    api = TestClient(app)
    events = lambda: [_json.loads(x[6:]) for x in api.get(f"/assess/{sid}/stream").text.split("\n\n") if x.startswith("data: {")]
    first = events()
    assert [e["name"] for e in first if e.get("stage") == "assessing"] == ["detect", "lookup", "rules", "investigate"]
    assert first[-1]["type"] == "case" and first[-1]["assessment"]["verdict"] is None
    assert api.get("/assess/nope/stream").status_code == 404


def test_reasons_carry_locations_and_per_evidence_scores(tmp_path):
    facts = TransactionFacts(seller_requests=[F("gửi OTP", "gửi mình mã OTP")], based_on=["e1"])
    cfg, st, sid = _case(tmp_path, facts, texts=("[left] Bán iPhone 13\n[left] gửi mình mã OTP nhé",))
    a = am.assess_case(st, sid, cfg)
    top = a.reasons[0]
    assert top.finding_id == "TXN_OTP_REQUEST" and top.severity == "critical"
    assert top.where[0].evidence_id == "e1" and top.where[0].file == "f1.txt"
    assert top.where[0].quote == "gửi mình mã OTP"
    assert [e.evidence_id for e in a.evidence] == ["e1"]
    assert all(r.severity != "info" for r in a.reasons)


def test_report_marks_the_suspicious_words_and_escapes_seller_text(tmp_path, monkeypatch):
    facts = TransactionFacts(seller_requests=[F("gửi OTP", "gui minh ma OTP")], based_on=["e1"])
    text = "[left] <script>alert(1)</script>\n[left] Gửi mình mã OTP nhé\n[right] ok"
    cfg, st, sid = _case(tmp_path, facts, texts=(text,))
    st.close()

    monkeypatch.setattr("common.config.effective", lambda: cfg)
    r = TestClient(app).get(f"/assess/{sid}/report")
    assert r.status_code == 200 and "script-src" not in r.headers["content-security-policy"]
    assert "default-src 'none'" in r.headers["content-security-policy"]
    html = r.text
    assert "<script>" not in html and "&lt;script&gt;" in html
    assert 'class="b left"' in html and 'class="b right"' in html
    assert ">Gửi mình mã OTP</mark>" in html
    assert "Chưa có kết luận" in html


def test_restart_reanalyses_from_the_stored_structured_artifact(tmp_path):
    from phases.extractor.preprocess.intake import evidence_text, ingest_url

    art = ingest_url("https://viettelpost.vn-giaolai.com/thanh-toan")
    cfg, st, sid = _case(tmp_path, texts=())
    st.add_attachment(sid, art.artifact_id, "link", "url", text=evidence_text(art),
                      artifact_json=art.model_dump_json())
    a = am.assess_case(st, sid, cfg)
    hosts = [loc.quote for r in a.reasons for loc in r.where]
    assert "viettelpost.vn-giaolai.com" in hosts


def test_same_words_same_kind_of_signal_count_once(tmp_path):
    text = "[left] Mình ở xa nên không gặp được\n[left] gửi mình mã OTP để giữ máy nhé"
    facts = TransactionFacts(seller_claims=[F("ở xa", "Mình ở xa nên không gặp được")],
                             seller_requests=[F("gửi OTP", "gửi mình mã OTP để giữ máy")], based_on=["e1"])
    cfg, st, sid = _case(tmp_path, facts, texts=(text,))
    ids = {f.finding_id for f in am.assess_case(st, sid, cfg).reasons}
    assert {"TXN_OTP_REQUEST", "TXN_AVOIDS_MEETING"} <= ids
    assert not ids & {"CONTENT_CREDENTIAL_REQUEST", "SCAM_BANK_OTP"}


def test_one_sentence_two_signals_are_both_kept(tmp_path):
    q = "bạn cọc trước 5tr giữ máy nhé, kẻo người khác mua"
    facts = TransactionFacts(deposit=F("5tr", "cọc trước 5tr"), deposit_vnd=5_000_000,
                             seller_requests=[F("cọc giữ máy", q)], based_on=["e1"])
    cfg, st, sid = _case(tmp_path, facts, texts=(f"[left] {q}",))
    ids = {f.finding_id for f in am.assess_case(st, sid, cfg).reasons}
    assert {"TXN_DEPOSIT_BEFORE_INSPECTION", "TXN_PRESSURE"} <= ids


JEE = ("Jee's Portfolio: https://jeeagency.vn/\njee.talent@gmail.com\n0707 011 995\n"
       "Cảnh báo cho các bạn thực tập vào đây bị bào nhé.\n373 6 1 44")


def test_checks_list_every_phone_and_domain_with_an_honest_status(tmp_path):
    cfg, st, sid = _case(tmp_path, texts=(JEE,))
    cfg.assistant.allow_web_search = False
    off = {(c.target, c.check): c.status for c in am.assess_case(st, sid, cfg).checks}
    assert off == {("0707 011 995", "blacklist"): "no_match", ("jeeagency.vn", "blacklist"): "no_match",
                   ("jee.talent@gmail.com", "blacklist"): "not_checked",
                   ("0707 011 995", "web_search"): "not_checked", ("jee.talent@gmail.com", "web_search"): "not_checked",
                   ("jeeagency.vn", "domain_age"): "not_checked", ("jeeagency.vn", "safe_browsing"): "not_checked",
                   ("jeeagency.vn", "urlhaus"): "not_checked", ("jeeagency.vn", "virustotal"): "not_checked"}

    cfg.assistant.allow_web_search = True
    on = {(c.target, c.check): c.status for c in am.assess_case(st, sid, cfg).checks}
    assert on[("jeeagency.vn", "domain_age")] == "tool_error"
    assert on[("0707 011 995", "web_search")] == "tool_error"


def test_otp_warning_keeps_its_context_even_when_extraction_omits_it(tmp_path):
    text = "Bạn có thể mất tiền nếu cung cấp mã OTP cho người khác."
    facts = TransactionFacts(seller_requests=[F("gửi mã OTP", "cung cấp mã OTP")], based_on=["e1"])
    cfg, st, sid = _case(tmp_path, facts, texts=(text,))
    assert "TXN_OTP_REQUEST" not in {r.finding_id for r in am.assess_case(st, sid, cfg).reasons}


def test_phone_and_email_web_reports_need_the_value_next_to_a_scam_word(monkeypatch):
    from phases.risk_detection import threat_intel as ti

    pages = {
        "0707011995 lừa đảo": [{"title": "Cảnh báo lừa đảo: 0707.011.995 Jee Agency", "url": "https://x.vn/a", "snippet": ""},
                               {"title": "Cảnh báo 0707", "url": "https://x.vn/b", "snippet": "011995"},
                               {"title": "Lừa đảo 0707 vụ từ năm 011995", "url": "https://x.vn/c", "snippet": ""},
                               {"title": "Cảnh báo 107070119951", "url": "https://x.vn/d", "snippet": ""},
                               {"title": "Danh bạ", "url": "https://y.vn", "snippet": "0707011995"}],
        "jee.talent@gmail.com lừa đảo": [{"title": "Tuyển diễn viên", "url": "https://z.vn", "snippet": "jee.talent@gmail.com"}],
    }
    monkeypatch.setattr(ti, "web_search", lambda q, cfg: pages.get(q, []))
    cfg = am.load_config() if hasattr(am, "load_config") else None
    from common.config import load_config
    cfg = load_config()
    cfg.assistant.allow_web_search = True
    art = am.ingest_text if False else None
    from phases.extractor.preprocess.intake import ingest_text
    art = ingest_text("Liên hệ 0707 011 995 hoặc jee.talent@gmail.com", am.SourceType.CHAT)
    got = {f.evidence["target"]: f.evidence for f in ti.ThreatIntelAnalyzer()._web_reports(art, cfg)}
    assert got["0707 011 995"]["status"] == "hit" and len(got["0707 011 995"]["results"]) == 1
    assert got["jee.talent@gmail.com"]["status"] == "no_match"
    fs = {f.evidence["target"]: f for f in ti.ThreatIntelAnalyzer()._web_reports(art, cfg)}
    assert (fs["0707 011 995"].severity, fs["0707 011 995"].confidence) == ("medium", 0.4)
    assert fs["jee.talent@gmail.com"].severity == "info"
    assert not ti._mentions("Cảnh báo lừa đảo giả mạo tổng đài 19001234", "19001234", "phone")
    assert not ti._mentions("Cảnh báo lừa đảo.\nGọi 19001234 để được hỗ trợ", "19001234", "phone")


def test_upload_waits_for_contact_roles_and_reuses_filtered_checks(tmp_path, monkeypatch):
    from phases.extractor.preprocess.intake import ingest_text
    from phases.risk_detection import threat_intel

    cfg, st, sid = _case(tmp_path, texts=())
    cfg.assistant.allow_web_search = True
    cfg.analyzers.web_live = False
    cfg.threat_intel.db_path = str(tmp_path / "intel.sqlite")
    searched = []
    monkeypatch.setattr(threat_intel, "web_search", lambda q, cfg: searched.append(q) or [])
    own = "Số của tôi là 0912 345 678"
    text = f"{own}\nLiên hệ shop 0976543210"
    art = ingest_text(text)
    initial = am.analyze_upload(art, cfg)
    assert not searched and len(art.phones) == 2
    st.add_attachment(sid, "e1", "chat", "text", text=text, artifact_json=art.model_dump_json(),
                      result_json=initial.model_dump_json())
    st.add_facts(sid, TransactionFacts(customer_phones=[F("0912345678", own)], based_on=["e1"]).model_dump_json())
    for _ in range(2):
        checks = am.assess_case(st, sid, cfg).checks
        assert {c.target for c in checks if c.kind == "phone"} == {"0976543210"}
    assert searched == ["0976543210 lừa đảo"]


def test_evidence_stored_before_an_extraction_fix_is_re_read(tmp_path):
    from phases.extractor.preprocess.intake import _url_item, ingest_text

    cfg, st, sid = _case(tmp_path, texts=())
    cfg.assistant.allow_web_search = False
    old = ingest_text(JEE, am.SourceType.CHAT)
    old.urls.append(_url_item("jee.talent", "ocr"))
    old.phones.append("373 6 1 44")
    st.add_attachment(sid, "old1", "old.png", "image", text=JEE, artifact_json=old.model_dump_json())
    targets = {c.target for c in am.assess_case(st, sid, cfg).checks}
    assert targets == {"jeeagency.vn", "0707 011 995", "jee.talent@gmail.com"}


def test_short_link_is_expanded_without_visiting_and_landing_is_checked_online(tmp_path, monkeypatch):
    from common.tools import url_reputation

    calls = []
    monkeypatch.setattr(url_reputation, "expand_shortlink", lambda url, cfg: calls.append(url) or ("no_match", "https://shopee-hoantien.top/x"))
    monkeypatch.setattr(url_reputation, "safe_browsing",
                        lambda url: ("hit", "social_engineering") if "shopee-hoantien" in url else ("no_match", None))
    monkeypatch.setattr(url_reputation, "urlhaus", lambda url, host: ("not_checked", "thiếu URLHAUS_AUTH_KEY"))
    monkeypatch.setattr(url_reputation, "virustotal", lambda url, dom: ("tool_error", "hết quota miễn phí"))
    cfg, st, sid = _case(tmp_path, texts=("Nhận hoàn tiền tại https://bit.ly/abc123",))
    a = am.assess_case(st, sid, cfg)
    got = {(c.target, c.check): (c.status, c.detail) for c in a.checks}
    assert calls == ["https://bit.ly/abc123"]
    assert got[("bit.ly/abc123", "expand")] == ("no_match", "https://shopee-hoantien.top/x")
    assert got[("shopee-hoantien.top", "safe_browsing")] == ("hit", "social_engineering")
    assert got[("shopee-hoantien.top", "urlhaus")][0] == "not_checked"
    assert got[("shopee-hoantien.top", "virustotal")][0] == "tool_error"
    assert any(f.finding_id == "INTEL_SAFE_BROWSING" and f.severity == "critical" for f in a.reasons)


def test_expand_shortlink_never_contacts_the_destination(monkeypatch):
    import requests

    import common.domains as domains
    from common.tools import url_reputation

    asked = []

    class R:
        status_code, headers = 301, {"Location": "https://evil.example/claim?id=victim42"}

    monkeypatch.setattr(domains, "host_is_internal", lambda h: False)
    monkeypatch.setattr(requests, "head", lambda url, **k: asked.append(url) or R())
    assert url_reputation.expand_shortlink("https://bit.ly/x", Config()) == ("no_match", "https://evil.example/claim?id=victim42")
    assert asked == ["https://bit.ly/x"]


def _addr(place, check, status, detail=None, **extra):
    from common.schema import Finding
    return Finding(id="INTEL_ADDRESS", analyzer="threat_intel", severity="info", title="",
                   description="", evidence={"target": place, "check": check, "status": status, "detail": detail, **extra})


def test_address_checks_are_gathered_and_a_different_province_is_flagged():
    from common.schema import AnalysisResult
    def res(*fs):
        return AnalysisResult.model_construct(findings=list(fs), iocs=[], analyzer_status={})
    hcm = res(_addr("171 Đặng Văn Bi, Thủ Đức", "geocode", "ok", "Trường Thọ, TP HCM", area="Thành phố Hồ Chí Minh", code="VN-SG"),
              _addr("171 Đặng Văn Bi, Thủ Đức", "place_reviews", "miss"))
    hcm2 = res(_addr("Thủ Đức, Tp Hồ Chí Minh", "geocode", "ok", "Thủ Đức", area="Hồ Chí Minh", code="VN-SG"))
    hn = res(_addr("Hoàn Kiếm, Hà Nội", "geocode", "ok", "Hoàn Kiếm", area="Hà Nội", code="VN-HN"))
    def checks(*results):
        return {(c.target, c.check): c for c in am._checks([({"artifact_id": str(i)}, r) for i, r in enumerate(results)])}
    same = checks(hcm, hcm2)
    assert same[("171 Đặng Văn Bi, Thủ Đức", "place_reviews")].status == "miss"
    assert (same[("Các địa chỉ trên", "same_area")].status, same[("Các địa chỉ trên", "same_area")].detail) == ("ok", "Thành phố Hồ Chí Minh")
    assert checks(hcm, hn)[("Các địa chỉ trên", "same_area")].status == "hit"
    assert ("Các địa chỉ trên", "same_area") not in checks(hcm)
    twice = checks(hcm, hcm2, hcm)
    assert twice[("171 Đặng Văn Bi, Thủ Đức", "geocode")].evidence_ids == ["0", "2"]
    assert twice[("Các địa chỉ trên", "same_area")].evidence_ids == []


def test_shop_reviews_at_the_address_are_read_and_complaints_flagged(monkeypatch):
    import common.tools.maps as maps
    from phases.risk_detection.threat_intel import ThreatIntelAnalyzer
    from phases.extractor.preprocess.intake import ingest_text
    from common.schema import SourceType
    monkeypatch.setattr(maps, "geocode", lambda p: ("ok", "Thủ Đức", "Thành phố Hồ Chí Minh", "VN-SG"))
    shop = {"id": "p1", "displayName": {"text": "Táo Xanh"}, "formattedAddress": "171 Đ. Đặng Văn Bi, Thủ Đức, Hồ Chí Minh",
            "types": ["cell_phone_store", "establishment"], "rating": 4.1, "userRatingCount": 12, "googleMapsUri": "https://maps.google.com/?cid=1",
            "reviews": [{"rating": 1, "relativePublishTimeDescription": "2 tuần trước", "text": {"text": "Cọc rồi không giao máy, lừa đảo"}},
                        {"rating": 5, "text": {"text": "Máy đẹp"}}]}
    other = dict(shop, id="p2", formattedAddress="53 Đặng Văn Bi, Thủ Đức")
    monkeypatch.setattr(maps, "place_search", lambda q: ("ok", [other, shop] if q.startswith("171") else [other]))
    cfg = Config()
    cfg.assistant.allow_web_search = True
    art = ingest_text("Shop: 171 Đường Đặng Văn Bi, Thủ Đức, Tphcm\n📍 99 Lê Lợi, Q1, HCM\n[right] em ở 5 Lê Duẩn, Q1, HCM", SourceType.CHAT)
    assert art.addresses == ["99 Lê Lợi, Q1, HCM", "171 Đường Đặng Văn Bi, Thủ Đức, Tphcm"]
    got = {(f.evidence["target"], f.evidence["check"]): f.evidence for f in ThreatIntelAnalyzer()._address_reports(art, cfg)}
    hit = got[("171 Đường Đặng Văn Bi, Thủ Đức, Tphcm", "place_reviews")]
    assert hit["status"] == "hit" and hit["detail"] == "Táo Xanh: 4.1★ (12 đánh giá), 1 bình luận than phiền"
    assert hit["reviews"][0] == "1★ 2 tuần trước: Cọc rồi không giao máy, lừa đảo" and hit["url"]
    scored = [f for f in ThreatIntelAnalyzer()._address_reports(art, cfg) if f.severity != "info"]
    assert [(f.evidence["check"], f.severity) for f in scored] == [("place_reviews", "medium")]
    assert got[("99 Lê Lợi, Q1, HCM", "place_reviews")]["status"] == "miss"
    cfg.assistant.allow_web_search = False
    assert {f.evidence["status"] for f in ThreatIntelAnalyzer()._address_reports(art, cfg)} == {"not_checked"}


def test_geocode_retries_without_the_house_number(monkeypatch):
    import common.tools.maps as maps
    asked = []

    def fake(q):
        asked.append(q)
        return None if q[0].isdigit() else {"address": {"suburb": "Trường Thọ", "state": "Thành phố Hồ Chí Minh", "ISO3166-2-lvl4": "VN-SG"}}

    monkeypatch.setattr(maps, "_nominatim", fake)
    maps._geo.clear()
    assert maps.geocode("171 Đặng Văn Bi (Phường Thủ Đức, TP Hồ Chí Minh mới)") == (
        "ok", "Trường Thọ, Thành phố Hồ Chí Minh", "Thành phố Hồ Chí Minh", "VN-SG")
    assert asked == ["171 Đặng Văn Bi Phường Thủ Đức, TP Hồ Chí Minh", "Đặng Văn Bi Phường Thủ Đức, TP Hồ Chí Minh"]


def test_evidence_analysis_is_reused_from_the_db_after_a_restart(tmp_path, monkeypatch):
    import common.store.main as sm
    cfg, st, sid = _case(tmp_path, texts=("Cọc trước 2tr nhé",))
    cfg.assistant.allow_web_search = False
    calls = []
    real = am.analyze_artifact
    monkeypatch.setattr(am, "analyze_artifact", lambda art, c: calls.append(1) or real(art, c))
    first = am.assess_case(st, sid, cfg)
    again = am.assess_case(st, sid, cfg)
    assert len(calls) == 1 and again.reasons == first.reasons
    monkeypatch.setattr(sm, "RESULT_VERSION", sm.RESULT_VERSION + 1)
    am.assess_case(st, sid, cfg)
    am.assess_case(st, sid, cfg)
    assert len(calls) == 2


def test_each_evidence_lists_the_tools_that_ran_on_it():
    from common.schema import AnalysisResult
    from common.schema import Finding
    hit = Finding(id="SCAM_LOAN_UPFRONT", analyzer="scam_patterns", severity="high", title="Bao duyệt", description="")
    res = AnalysisResult.model_construct(findings=[hit, _addr("x", "geocode", "ok")], iocs=[], analyzer_status={
        "scam_patterns": "ok", "threat_intel": "ok", "web_live": "degraded:WEB_LIVE_SKIPPED", "content_nlp": "error:ValueError"})
    tools = {t.name: t for t in am._tools(res)}
    assert (tools["scam_patterns"].found, tools["threat_intel"].found) == (["Bao duyệt"], [])
    assert (tools["web_live"].status, tools["web_live"].detail) == ("degraded", "WEB_LIVE_SKIPPED")
    assert tools["content_nlp"].status == "error" and am._tools(None) == []


def test_each_evidence_lists_the_key_facts_quoted_from_it():
    from common.schema import Fact, TransactionFacts
    f = TransactionFacts(product=Fact(value="iPhone", source="e1", quote="iPhone"),
                         asking_price=Fact(value="9tr9", source="e2", quote="9.900.000 đ"),
                         seller_contacts=[Fact(value="0902", source="e2", quote="0902")])
    assert am._facts_from(f, "e1") == ["product"]
    assert am._facts_from(f, "e2") == ["asking_price", "seller_identity"]
    assert am._facts_from(None, "e1") == []


def test_deleting_a_case_keeps_an_image_another_case_still_uses(tmp_path):
    from common.store.main import SessionStore
    cfg = Config(); cfg.assistant.db_path = str(tmp_path / "s.sqlite")
    st = SessionStore(cfg); st.connect()
    img = tmp_path / "same.img"; img.write_bytes(b"x")
    a, b = st.create_session()["id"], st.create_session()["id"]
    for sid in (a, b):
        st.add_attachment(sid, "art", "image2.png", "image", bytes_ref=str(img))
    st.delete_session(a)
    assert img.exists()
    att = st.get_attachments(b)[0]
    st.delete_attachment(b, att["id"])
    assert not img.exists()


def test_an_old_link_gets_its_page_read_once_and_facts_re_extracted(tmp_path, monkeypatch):
    from common.tools import web_live as W
    cfg, st, sid = _case(tmp_path, texts=())
    cfg.assistant.allow_web_search = True
    st.add_attachment(sid, "u1", "https://shop.vn/a", "url", text="https://shop.vn/a")
    st.add_facts(sid, "{}")
    reads, extracts = [], []
    monkeypatch.setattr(W, "page_text", lambda url, c: reads.append(url) or "Bán iPhone 13 giá 9.900.000đ")
    monkeypatch.setattr(am, "_reextract", lambda store, s, c, only: extracts.append((s, only)))
    monkeypatch.setattr(am, "analyze_artifact", lambda art, c: am.AnalysisResult())
    am.assess_case(st, sid, cfg)
    am.assess_case(st, sid, cfg)
    assert reads == ["https://shop.vn/a"] and extracts == [(sid, {"u1"})]
    assert st.get_attachments(sid)[0]["text"].endswith("Bán iPhone 13 giá 9.900.000đ")


def _agent(monkeypatch, result):
    import phases.investigator.main as ig
    runs = []

    def fake(store, sid, config, **kw):
        runs.append(sid)
        if result is None:
            raise RuntimeError("no key")
        return result
        yield

    monkeypatch.setattr(ig, "investigate", fake)
    return ig, runs


_VERDICT = {"verdict": "SUSPICIOUS", "tools_called": ["check_bank_account"], "floors_applied": [],
            "reasons": [{"text": "Đòi cọc trước", "quote": "Chuyển cọc", "evidence_id": "e2", "grounded": True},
                        {"text": "bịa", "quote": "không có", "evidence_id": "e1", "grounded": False}]}


def test_the_case_verdict_is_the_agents_and_is_reused_until_the_inputs_change(tmp_path, monkeypatch):
    ig, runs = _agent(monkeypatch, _VERDICT)
    cfg, st, sid = _case(tmp_path, texts=("Bán MacBook", "Chuyển cọc trước 50% nhé"))
    first = ig.cached_case(st, sid, cfg)
    assert (first.verdict, first.summary) == ("suspicious", "Đòi cọc trước")
    assert [r["quote"] for r in first.agent.reasons] == ["Chuyển cọc"] and first.agent.tools_called == ["check_bank_account"]
    assert ig.case_json(st, sid, cfg) == first.model_dump_json() and len(runs) == 1
    st.add_attachment(sid, "e3", "f3.txt", "text", text="ok")
    ig.case_json(st, sid, cfg)
    cfg.assistant.allow_web_search = not cfg.assistant.allow_web_search
    ig.case_json(st, sid, cfg)
    assert len(runs) == 3


def test_a_failed_investigation_gives_no_verdict_and_is_not_saved(tmp_path, monkeypatch):
    ig, runs = _agent(monkeypatch, None)
    cfg, st, sid = _case(tmp_path)
    case = ig.cached_case(st, sid, cfg)
    assert case.verdict is None and case.agent is None and case.summary == ig.NO_VERDICT
    ig.case_json(st, sid, cfg)
    assert len(runs) == 2


def test_assessment_reports_its_stages_in_order(tmp_path, monkeypatch):
    ig, _ = _agent(monkeypatch, _VERDICT)
    cfg, st, sid = _case(tmp_path)
    steps, seen = am.assess_steps(st, sid, cfg), []
    try:
        while True:
            seen.append(next(steps))
    except StopIteration as stop:
        assert stop.value.verdict is None
    assert seen == ["detect", "lookup", "rules"]
    names = [e["name"] for e in ig.case_steps(st, sid, cfg) if e.get("stage") == "assessing"]
    assert names == ["detect", "lookup", "rules", "investigate"]
    assert list(ig.case_steps(st, sid, cfg)) == []


def test_reasons_from_a_crawled_page_name_that_page():
    from common.schema import Finding, Severity
    f = Finding(id="X", analyzer="transaction", severity=Severity.HIGH, title="t",
                description="d", evidence={"facts": [{"source": "ev1~ab12cd34", "quote": "chuyển khoản trước"}]})
    nodes = [{"id": "ev1~ab12cd34", "value": "https://pay.xyz"}]
    [r] = am._reasons([f], [], nodes)
    assert [(w.evidence_id, w.file, w.quote) for w in r.where] == [("ev1~ab12cd34", "https://pay.xyz", "chuyển khoản trước")]
