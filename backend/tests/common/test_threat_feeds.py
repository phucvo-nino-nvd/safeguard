import io
import zipfile

import requests

from common import threat_feeds
from common.threat_feeds import ThreatIntelStore
from common.config import Config


class _Resp:
    def __init__(self, text="", content=b""):
        self.text, self.content = text, content

    def raise_for_status(self):
        pass


def test_sync_never_flags_a_popular_domain_but_keeps_hosted_scam_subdomains(tmp_path, monkeypatch):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("top.csv", "1,google.com\n2,vercel.app\n")
    feeds = {
        "openphish": _Resp("https://sites.google.com/view/hoan-tien\nhttps://shopee-hoantien.vercel.app/x\n"),
        "chongluadao": _Resp("3gviettel.vn\n"),
        "tranco": _Resp(content=buf.getvalue()),
    }
    monkeypatch.setattr(requests, "get",
                        lambda url, **k: next(r for n, r in feeds.items() if threat_feeds._FEED_URLS[n] == url))
    cfg = Config()
    cfg.threat_intel.db_path = str(tmp_path / "intel.sqlite")
    cfg.threat_intel.snapshot_path = str(tmp_path / "none.jsonl")
    cfg.threat_intel.feeds = list(feeds)
    store = ThreatIntelStore(cfg)
    store.sync()

    def rep(d):
        return store.lookup_domain(d)["reputation"]

    assert rep("google.com") == "clean" and rep("vercel.app") == "clean"
    assert rep("shopee-hoantien.vercel.app") == "malicious"
    assert rep("3gviettel.vn") == "malicious"
    assert store.lookup_url("https://sites.google.com/view/hoan-tien")["reputation"] == "malicious"
