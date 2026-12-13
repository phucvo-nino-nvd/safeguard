from __future__ import annotations

from types import SimpleNamespace

import phases.investigator.assessment as am
import common.tools.scam_judge as sj
from common.config import Config
from phases.investigator.tools.risk_detection.transaction import detect_transaction
from common.schema import Finding, Severity
from common.schema import ScamSignal, TransactionFacts


class _Client:
    calls: list = []

    def __init__(self, **kw):
        self.kw = kw

    def system_one(self, state, questions, **kw):
        _Client.calls.append((self.kw, state, sorted(questions)))
        p = {"fake_rental": 0.92, "community_warning": 0.4}
        return SimpleNamespace(nouls={f: SimpleNamespace(noul=p.get(f, 0.01)) for f in questions})


def test_judge_asks_one_question_per_script_and_needs_key(monkeypatch):
    monkeypatch.setattr(sj, "TypeSafeClient", _Client)
    cfg = Config()
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    assert sj.judge_scams({"e1": "x"}, cfg) == ([], None)
    monkeypatch.setenv("OPENROUTER_API_KEY", "k")
    signals, model = sj.judge_scams({"e1": "Cọc 5tr mình gửi chìa khoá"}, cfg)
    kw, state, asked = _Client.calls[-1]
    assert model == "typesafe/jev-1.13" == kw["model"] and state["evidence"] == {"e1": "Cọc 5tr mình gửi chìa khoá"}
    assert asked == sorted(sj.QUESTIONS) and len(signals) == 12
    assert {s.family: s.probability for s in signals}["fake_rental"] == 0.92


def test_benchmark_reuses_typesafe_only_for_identical_requests(tmp_path, monkeypatch):
    monkeypatch.setattr(sj, "TypeSafeClient", _Client)
    monkeypatch.setattr(_Client, "calls", [])
    monkeypatch.setenv("OPENROUTER_API_KEY", "dummy")
    cfg = Config()
    cfg.assistant.benchmark_cache_path = str(tmp_path / "external.sqlite")
    evidence = {"e1": "Cọc 5tr mình gửi chìa khoá"}
    first = sj.judge_scams(evidence, cfg)
    cfg.assistant.model = "other-backbone"
    assert sj.judge_scams(evidence, cfg) == first
    assert len(_Client.calls) == 1
    sj.judge_scams({"e1": "Cọc 1tr"}, cfg)
    cfg.assistant.scam_model = "other-classifier"
    sj.judge_scams(evidence, cfg)
    assert len(_Client.calls) == 3


def test_only_confident_signals_become_findings():
    facts = TransactionFacts(scam_model="typesafe/jev-1.13", scam_signals=[
        ScamSignal(family="fake_rental", probability=0.92), ScamSignal(family="community_warning", probability=0.4)])
    found = {f.id: f for f in detect_transaction(facts)}
    assert "SCAM_FAKE_RENTAL" in found and "SCAM_COMMUNITY_WARNING" not in found
    assert found["SCAM_FAKE_RENTAL"].severity == Severity.MEDIUM.value and "92%" in found["SCAM_FAKE_RENTAL"].description


def _kw(fid, sev=Severity.HIGH):
    return Finding(id=fid, analyzer="scam_patterns", severity=sev, title="t", description="d")


def test_keyword_guesses_drop_once_judged_and_are_capped_otherwise():
    url = _kw("URL_SHORTENER")
    tagged = [(_kw("SCAM_FAKE_RENTAL"), "e1"), (url, "e1"), (_kw("SCAM_BANK_OTP"), "e2")]
    out = am._keyword_guesses(tagged, {"e1"})
    assert [(f.id, aid) for f, aid in out] == [("URL_SHORTENER", "e1"), ("SCAM_BANK_OTP", "e2")]
    assert out[1][0].severity == Severity.MEDIUM.value and "Đoán theo từ khoá" in out[1][0].description
    assert out[0][0] is url


def test_cases_extracted_before_the_judge_get_judged_once_on_assess(tmp_path, monkeypatch):
    from common.store.main import SessionStore
    cfg = Config()
    cfg.assistant.db_path = str(tmp_path / "s.sqlite")
    cfg.threat_intel.db_path = str(tmp_path / "i.sqlite")
    cfg.assistant.allow_web_search = False
    st = SessionStore(cfg)
    st.connect()
    sid = st.create_session()["id"]
    st.add_attachment(sid, "e1", "e1.txt", "text", text="Cọc 8tr mình gửi chìa khoá")
    st.add_facts(sid, TransactionFacts(based_on=["e1"]).model_dump_json())
    calls = []
    monkeypatch.setattr(am, "judge_scams", lambda ev, c: calls.append(ev) or ([ScamSignal(family="fake_rental", probability=0.9)], "typesafe/jev-1.13"))
    am._ensure_judged(st, sid, cfg)
    am._ensure_judged(st, sid, cfg)
    latest = TransactionFacts.model_validate(st.get_facts(sid)[-1]["facts"])
    assert len(calls) == 1 and latest.scam_model == "typesafe/jev-1.13" and len(st.get_facts(sid)) == 2


def test_a_pasted_link_is_analyzed_alone_not_with_every_link_on_its_page(tmp_path, monkeypatch):
    from phases.extractor.preprocess.intake import ingest_text
    from common.schema import SourceType
    from common.store.main import SessionStore
    cfg = Config()
    cfg.assistant.db_path = str(tmp_path / "s.sqlite")
    cfg.threat_intel.db_path = str(tmp_path / "i.sqlite")
    st = SessionStore(cfg)
    st.connect()
    sid = st.create_session()["id"]
    art = ingest_text("https://www.agoda.com/hotel\nĐặt phòng https://careersatagoda.com https://app.appsflyer.com/x", SourceType.URL)
    assert len(art.urls) == 3
    st.add_attachment(sid, art.artifact_id, "link", "url", text="https://www.agoda.com/hotel\nĐặt phòng",
                      artifact_json=art.model_dump_json(), result_json=am.AnalysisResult().model_dump_json())
    seen = []
    monkeypatch.setattr(am, "analyze_artifact", lambda a, c: seen.append([u.href for u in a.urls]) or am.AnalysisResult())
    att = st.get_attachments(sid)[0]
    am._evidence_result(st, sid, att, cfg)
    am._evidence_result(st, sid, st.get_attachments(sid)[0], cfg)
    assert seen == [["https://www.agoda.com/hotel"]]
