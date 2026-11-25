"""Case verdict: a critical sign stops the deal; missing facts are never 'safe'."""

from __future__ import annotations

from fastapi.testclient import TestClient

import assessor.main as am
from api.main import app
from assessor.schema import CaseVerdict
from core.config import Config
from extractor.schema import Fact, TransactionFacts
from store.main import SessionStore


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
        st.add_facts(sid, facts.based_on, facts.model_dump_json(), "m")
    return cfg, st, sid


def test_no_extraction_is_verification_required_not_safe(tmp_path):
    cfg, st, sid = _case(tmp_path)
    a = am.assess_case(st, sid, cfg)
    assert a.verdict == CaseVerdict.VERIFICATION_REQUIRED
    assert a.missing == ["facts_not_extracted"] and a.facts_version is None
    assert a.not_checked  # never silently claims the unrun checks passed


def test_critical_alone_is_high_risk_even_below_score_threshold(tmp_path):
    facts = TransactionFacts(seller_requests=[F("gửi OTP", "gửi mình mã OTP")], based_on=["e1"])
    cfg, st, sid = _case(tmp_path, facts)
    a = am.assess_case(st, sid, cfg)
    assert a.score < cfg.scoring.likely_phishing_threshold
    assert a.verdict == CaseVerdict.HIGH_RISK


def test_cod_with_known_facts_is_low_risk(tmp_path):
    facts = TransactionFacts(product=F("MacBook Air M1"), asking_price=F("12tr"), asking_price_vnd=12_000_000,
                             payment_method=F("gặp trực tiếp", "gặp trực tiếp xem máy rồi trả tiền"),
                             seller_name=F("Bình"), based_on=["e1"])
    cfg, st, sid = _case(tmp_path, facts)
    a = am.assess_case(st, sid, cfg)
    assert a.verdict == CaseVerdict.LOW_RISK and a.missing == [] and not a.facts_stale


def test_new_evidence_after_extraction_makes_it_stale(tmp_path):
    facts = TransactionFacts(product=F("MacBook Air M1"), asking_price=F("12tr"),
                             payment_method=F("gặp trực tiếp"), seller_name=F("Bình"), based_on=["e1"])
    cfg, st, sid = _case(tmp_path, facts, texts=("Bán MacBook", "ảnh máy"))
    a = am.assess_case(st, sid, cfg)
    assert a.facts_stale and a.verdict == CaseVerdict.VERIFICATION_REQUIRED


def test_same_cue_on_two_screenshots_counts_once(tmp_path):
    text = "Mẹ ơi con đây, đổi số mới. Chuyển khoản gấp 5.000.000đ trước 22h, đừng nói với bố."
    cfg, st, sid = _case(tmp_path, texts=(text, text))
    ids = [f.id for f in am.assess_case(st, sid, cfg).findings]
    assert ids and len(ids) == len(set(ids))


def test_endpoint(tmp_path, monkeypatch):
    cfg, st, sid = _case(tmp_path)
    st.close()

    def _store():
        s = SessionStore(cfg)
        s.connect()
        return s

    monkeypatch.setattr(am, "open_session_store", _store)
    api = TestClient(app)
    assert api.get("/assess/nope").status_code == 404
    assert api.get(f"/assess/{sid}").json()["verdict"] == "verification_required"
