from common.config import Config
from phases.extractor.tools.phish_agent import build_bkb as B
from phases.extractor.tools.phish_agent import offline as O


def _claim(v):
    return {"mainsnak": {"datavalue": {"value": v}}}


def _entity(qid, en, sites=(), p31=(), aliases=(), owned_by=(), logos=(), labels=None):
    claims = {"P856": [_claim(s) for s in sites], "P31": [_claim({"id": c}) for c in p31],
              "P127": [_claim({"id": o}) for o in owned_by], "P154": [_claim(x) for x in logos]}
    return {"id": qid, "labels": {"en": {"value": en}, **(labels or {})},
            "aliases": {"en": [{"value": a} for a in aliases]}, "claims": claims}


def test_brand_takes_aliases_in_all_languages_and_parent_domains():
    insta = _entity("Q209330", "Instagram", sites=["https://www.instagram.com/"], aliases=["IG", "instagram"],
                    owned_by=["Q380"], logos=["Instagram logo 2022.svg"],
                    labels={"vi": {"value": "Instagram"}, "ja": {"value": "インスタグラム"}})
    meta = _entity("Q380", "Meta Platforms", sites=["https://about.meta.com"])
    b = B.to_brand(insta, {"Q380": meta})
    assert b["aka"] == ["インスタグラム", "IG"]
    assert b["domains"] == ["www.instagram.com", "about.meta.com"]
    assert b["commons_logos"] == ["Instagram logo 2022.svg"]


def test_web_hosting_categories_are_excluded():
    assert B.to_brand(_entity("Q1", "Bitly", sites=["https://bitly.com"], p31=["Q62694393"]), {}) is None
    assert B.to_brand(_entity("Q2", "NoSite"), {}) is None


def test_popularity_search_keeps_brands_whose_best_domain_is_in_top_50k():
    rows = [{"b": "Q1", "site": "https://www.paypal.com"}, {"b": "Q2", "site": "https://tiny.example"},
            {"b": "Q3", "site": "https://shop.rare.io"}, {"b": "Q3", "site": "https://rare.com"}]
    ranks = {"paypal.com": 120, "tiny.example": 900_000, "rare.io": 70_000, "rare.com": 40_000}
    assert B.popular(rows, ranks) == {"Q1", "Q3"}


def test_build_writes_a_bkb_that_the_retriever_loads(tmp_path, monkeypatch):
    monkeypatch.setattr(B, "tranco_ranks", lambda cache: {"vietcombank.com.vn": 9000})
    monkeypatch.setattr(B, "narrow_ids", lambda: {"Q1", "Q2"})
    monkeypatch.setattr(B, "popular_ids", lambda ranks: {"Q2"})
    ents = {"Q1": _entity("Q1", "Vietcombank", sites=["https://portal.vietcombank.com.vn"], aliases=["VCB"]),
            "Q2": _entity("Q2", "Bitly", sites=["https://bitly.com"], p31=["Q62694393"])}
    monkeypatch.setattr(B, "entities", lambda ids, props="": {i: ents[i] for i in ids if i in ents})
    monkeypatch.setattr(B, "safe_browsing_flagged", lambda domains: set())
    monkeypatch.setattr(B, "commons_logos", lambda b, d: [d / f"{b['qid']}_wd0.png"])
    out = tmp_path / "bkb.jsonl"
    assert B.build(out, Config(), detect=False, search=False) == 1
    cfg = Config()
    cfg.phish_agent.bkb_path = str(out)
    [brand] = O.load_bkb(cfg)
    assert (brand.name, brand.aka, brand.domains) == ("Vietcombank", ["VCB"], ["portal.vietcombank.com.vn"])
    assert brand.logos == [str(tmp_path / "logos" / "Q1_wd0.png")]


def test_multilingual_label_is_the_name_when_there_is_no_english_one():
    e = _entity("Q209330", "x", sites=["https://www.instagram.com/"])
    e["labels"] = {"he": {"value": "אינסטגרם"}, "mul": {"value": "Instagram"}}
    assert B.to_brand(e, {})["name"] == "Instagram"


def test_search_logos_keep_only_images_on_the_brand_domain(tmp_path, monkeypatch):
    class Resp:
        def __init__(self, data=None, content=b""):
            self.data, self.content = data, content

        def raise_for_status(self):
            pass

        def json(self):
            return self.data

    images = ["https://cdn.fake-logos.top/paypal.png", {"url": "https://www.paypalobjects.com/x.png"},
              "https://www.paypal.com/logo.png"]
    monkeypatch.setenv("TAVILY_API_KEY", "k")
    monkeypatch.setattr(B.requests, "post", lambda *a, **k: Resp({"images": images}))
    monkeypatch.setattr(B.requests, "get", lambda url, **k: Resp(content=url.encode()))
    monkeypatch.setattr(B, "save_png", lambda data, path: path.write_bytes(data) or True)
    got = B.search_logos({"qid": "Q1", "name": "PayPal", "domains": ["www.paypal.com"]}, tmp_path)
    assert [p.read_bytes() for p in got] == [b"https://www.paypal.com/logo.png"]
