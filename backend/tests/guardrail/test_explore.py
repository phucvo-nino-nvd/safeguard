from __future__ import annotations

import json

from roles.guardrail import explore as E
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
    finding = E.exploration_finding(nodes)
    assert finding.severity == "high" and "casino.bet" in finding.description
    checks = E.exploration_checks(nodes)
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
    import detectors.web_live as wl
    import roles.guardrail.main as am
    monkeypatch.setattr(wl, "read_page", lambda url, cfg: {"text": "Agoda", "links": ["https://app.appsflyer.com/x"], "images": []})
    monkeypatch.setattr(am, "analyze_artifact", lambda art, cfg: type("R", (), {"score": 0.0, "findings": []})())
    monkeypatch.setattr(E, "_review", lambda url, text, cfg: None)
    cfg = Config()
    assert E._probe_url("https://www.agoda.com/vi-vn/hotel.html", cfg)[1] == []
    assert E._probe_url("https://agoda-sale.vn/hotel.html", cfg)[1] == [("url", "https://app.appsflyer.com/x")]


def test_a_pasted_link_seeds_only_itself_not_every_link_on_its_page():
    store = FakeStore(["https://www.agoda.com/hotel", "https://app.appsflyer.com/x", "https://fareharbor.com/"], kind="url")
    assert [s["value"] for s in E._seeds(store, "s")] == ["https://www.agoda.com/hotel"]
    assert len(E._seeds(FakeStore(store.urls), "s")) == 3
