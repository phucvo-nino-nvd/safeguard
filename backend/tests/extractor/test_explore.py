from __future__ import annotations

import json

from phases.extractor import explore as E
from phases.investigator.assessment import exploration_checks, exploration_finding
from common.config import Config


class FakeStore:
    def __init__(self, urls, kind="chat"):
        self.urls, self.kind, self.saved = urls, kind, None

    def get_attachments(self, sid):
        return [{"artifact_id": "ev1", "kind": self.kind}]

    def get_artifact_json(self, sid, aid):
        return json.dumps({"urls": [{"href": u} for u in self.urls]})

    def set_exploration(self, sid, based_on, nodes):
        self.saved = (based_on, nodes)


def _fake_probe(tree):
    def probe(node, config):
        kids = tree.get(node["value"], [])
        status = "hit" if "casino" in node["value"] else "ok"
        review = {"category": "gambling", "risk": "high", "complaints": 0} if status == "hit" else None
        return {"status": status, "score": 0.0, "signs": [], "review": review}, kids
    return probe


def test_explore_follows_links_and_images_two_levels_deep_without_repeats(monkeypatch):
    tree = {
        "https://shop.vn/p": [("url", "https://pay.xyz"), ("image", "https://shop.vn/a.jpg"), ("url", "https://shop.vn/p")],
        "https://pay.xyz": [("url", "https://casino.bet")],
        "https://casino.bet": [("url", "https://deeper.example")],
    }
    monkeypatch.setattr(E, "_probe", _fake_probe(tree))
    store = FakeStore(["https://shop.vn/p"])
    nodes = E.explore_case(store, "s", Config())
    assert [(n["value"], n["depth"]) for n in nodes] == [
        ("https://shop.vn/p", 0), ("https://pay.xyz", 1), ("https://shop.vn/a.jpg", 1), ("https://casino.bet", 2)]
    assert nodes[3]["parent"] == "https://pay.xyz" and nodes[3]["root"] == "ev1"
    assert store.saved[0] == f"v{E.PROBE_VERSION}:ev1"
    finding = exploration_finding(nodes)
    assert finding.severity == "high" and "casino.bet" in finding.description
    checks = exploration_checks(nodes)
    assert [c.status for c in checks] == ["ok", "ok", "ok", "hit"] and checks[3].evidence_ids == ["ev1"]


def test_explore_stops_at_the_probe_budget(monkeypatch):
    tree = {"https://a.vn": [("url", f"https://s{i}.vn") for i in range(40)]}
    monkeypatch.setattr(E, "_probe", _fake_probe(tree))
    nodes = E.explore_case(FakeStore(["https://a.vn"]), "s", Config())
    assert len(nodes) == E.MAX_PROBES


def test_garbled_model_text_is_dropped_before_display():
    assert E._garbled("đánh giá đánh                     ...;            ...  ")
    assert E._garbled("chứng của c c  đánh  giá  đánh  bảo bảo c c  đánh c phải c phải c phien c t c không không không")
    assert E._garbled("Có thể được các       ")
    assert not E._garbled("Trang Modern Slavery Statement của Booking Holdings, công ty sở hữu Booking.com, Priceline, Agoda, ... cung cấp báo cáo.")
    assert not E._garbled("Thu thập rất nhiều loại dữ liệu cá nhân, bao gồm hộ chiếu, số thẻ, vị trí GPS.")


def test_official_platform_pages_are_not_crawled_further(monkeypatch):
    import common.tools.web_live as wl
    import phases.investigator.tools.risk_detection.artifact as am
    monkeypatch.setattr(wl, "read_page", lambda url, cfg: {"text": "Agoda", "links": ["https://app.appsflyer.com/x"], "images": []})
    monkeypatch.setattr(am, "analyze_artifact", lambda art, cfg: type("R", (), {"score": 0.0, "findings": []})())
    monkeypatch.setattr(E, "_review", lambda url, text, cfg: None)
    monkeypatch.setattr(E, "detect_url", lambda url, cfg: {"status": "not_checked"})
    cfg = Config()
    assert E._probe_url("https://www.agoda.com/vi-vn/hotel.html", cfg)[1] == []
    assert E._probe_url("https://agoda-sale.vn/hotel.html", cfg)[1] == [("url", "https://app.appsflyer.com/x")]


def test_a_pasted_link_seeds_only_itself_not_every_link_on_its_page():
    store = FakeStore(["https://www.agoda.com/hotel", "https://app.appsflyer.com/x", "https://fareharbor.com/"], kind="url")
    assert [s["value"] for s in E._seeds(store, "s")] == ["https://www.agoda.com/hotel"]
    assert len(E._seeds(FakeStore(store.urls), "s")) == 3


def _case(tmp_path, kind="image", urls=("https://shop.vn/p",)):
    from common.store.main import SessionStore
    cfg = Config()
    cfg.assistant.db_path = str(tmp_path / "s.sqlite")
    store = SessionStore(cfg)
    store.connect()
    sid = store.create_session()["id"]
    text = f"{urls[0]}\nnội dung {urls[0]}" if kind == "url" else "Cọc trước 2tr nhé"
    store.add_attachment(sid, "ev1", "chat.png", kind, text=text,
                         artifact_json=json.dumps({"urls": [{"href": u} for u in urls]}))
    return store, sid


def _page_tree(tree):
    def probe(node, config):
        kids = tree.get(node["value"], [])
        return {"status": "ok", "score": 0.0, "signs": [], "text": f"nội dung {node['value']}"}, kids
    return probe


def test_web_search_off_skips_the_crawl(tmp_path):
    store, sid = _case(tmp_path)
    cfg = Config()
    cfg.assistant.allow_web_search = False
    assert E.explore_case(store, sid, cfg) == [] and E.fresh_nodes(store, sid) == []


def test_crawled_pages_become_evidence_blocks_with_their_origin(tmp_path, monkeypatch):
    from phases.extractor.main import session_evidence
    monkeypatch.setattr(E, "_probe", _page_tree({"https://shop.vn/p": [("url", "https://pay.xyz")]}))
    store, sid = _case(tmp_path)
    assert set(session_evidence(store, sid)) == {"ev1"}
    E.explore_case(store, sid, Config())
    ev = session_evidence(store, sid)
    page, pay = E.node_id("ev1", "https://shop.vn/p"), E.node_id("ev1", "https://pay.xyz")
    assert set(ev) == {"ev1", page, pay}
    assert ev[page].startswith("[Trang https://shop.vn/p — link trong bằng chứng ev1]\nnội dung https://shop.vn/p")
    assert ev[pay].startswith("[Trang https://pay.xyz — mở từ https://shop.vn/p]")
    store.add_attachment(sid, "ev2", "note.txt", "text", text="thêm")
    assert set(session_evidence(store, sid)) == {"ev1", "ev2"}


def test_a_pasted_link_page_is_not_added_twice(tmp_path, monkeypatch):
    from phases.extractor.main import session_evidence
    monkeypatch.setattr(E, "_probe", _page_tree({"https://shop.vn/p": [("url", "https://pay.xyz")]}))
    store, sid = _case(tmp_path, kind="url")
    E.explore_case(store, sid, Config())
    assert set(session_evidence(store, sid)) == {"ev1", E.node_id("ev1", "https://pay.xyz")}


def test_explore_recovers_page_when_intake_only_saved_url(tmp_path, monkeypatch):
    from phases.extractor.main import session_evidence
    url = "https://shop.vn/p"
    store, sid = _case(tmp_path, kind="url")
    store.set_evidence(sid, "ev1", url, store.get_artifact_json(sid, "ev1"))
    monkeypatch.setattr(E, "_probe", _page_tree({}))
    E.explore_case(store, sid, Config())
    evidence = session_evidence(store, sid)
    assert evidence["ev1"] == url
    assert f"nội dung {url}" in evidence[E.node_id("ev1", url)]


def test_extraction_waits_for_the_crawl_and_reads_its_pages(tmp_path, monkeypatch):
    import phases.extractor.main as X
    from common.schema import TransactionFacts
    monkeypatch.setattr(E, "_probe", _page_tree({}))
    seen = {}

    def fake_extract(evidence, client, **kw):
        seen.update(evidence)
        return TransactionFacts(based_on=sorted(evidence))

    monkeypatch.setattr(X, "extract", fake_extract)
    monkeypatch.setattr(X, "judge_scams", lambda evidence, cfg: ([], None))
    store, sid = _case(tmp_path)
    X.extract_session(store, sid, client=None, model=None)
    assert set(seen) == {"ev1", E.node_id("ev1", "https://shop.vn/p")}
    assert store.get_exploration(sid) is not None


def test_a_page_phishagent_flags_is_a_hit_with_its_target_brand(monkeypatch):
    import common.tools.web_live as wl
    import phases.investigator.tools.risk_detection.artifact as am
    monkeypatch.setattr(wl, "read_page", lambda url, cfg: {"text": "Đăng nhập MoMo", "links": [], "images": []})
    monkeypatch.setattr(am, "analyze_artifact", lambda art, cfg: type("R", (), {"score": 0.0, "findings": []})())
    monkeypatch.setattr(E, "_review", lambda url, text, cfg: None)
    monkeypatch.setattr(E, "detect_url", lambda url, cfg: {"status": "hit", "phishing": True, "target_brand": "MoMo"})
    out, _ = E._probe_url("https://momo-hoantien.top/login", Config())
    assert out["status"] == "hit" and out["signs"][0] == "Trang giả mạo MoMo (PhishAgent)"
    assert out["phish"]["target_brand"] == "MoMo"


def test_phishagent_runs_even_when_the_page_text_cannot_be_read(monkeypatch):
    import common.tools.web_live as wl
    monkeypatch.setattr(wl, "read_page", lambda url, cfg: None)
    monkeypatch.setattr(E, "detect_url", lambda url, cfg: {"status": "hit", "phishing": True, "target_brand": "Vietcombank"})
    out, children = E._probe_url("https://vcb-xacthuc.top", Config())
    assert out["status"] == "hit" and out["signs"] == ["Trang giả mạo Vietcombank (PhishAgent)"] and children == []
