import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from common import config
from eval import benchmark, metrics, prepare


def test_deduplication_and_conflict():
    rows = [("ext_anti", "Chào  bạn", 0), ("ext_thormia", "CHÀO bạn", 0)]
    assert len(prepare.build(rows)) == 1
    with pytest.raises(ValueError, match="Conflicting labels"):
        prepare.build(rows + [("ext_anti", "Chào bạn", 1)])


def test_paired_metrics_exclude_incomplete_pairs():
    cases = [{"id": i, "y": y} for i, y in enumerate([1, 0, 1])]
    results = {
        ("codex", 0): {"verdict": "VERIFICATION_REQUIRED", "seconds": 1},
        ("codex", 1): {"verdict": "SUSPICIOUS", "seconds": 2},
        ("codex", 2): {"error": "Timeout"},
        ("safeguard", 0): {"verdict": "HIGH_RISK", "seconds": 3},
        ("safeguard", 1): {"verdict": "LOW_RISK", "seconds": 4},
        ("safeguard", 2): {"verdict": "LOW_RISK", "seconds": 2},
    }
    report = metrics.paired_report(cases, results)
    assert report["paired"] == 2 and report["positive"] == 1
    assert report["codex"]["review"] == report["codex"]["errors"] == 1
    assert report["codex"]["fpr"] == 1 and report["safeguard"]["only_correct"] == 2
    assert report["f1_delta"] == 1 and report["f1_delta_ci95"] == [1, 1]
    assert "f1_delta" not in metrics.paired_report(cases[:1], results)


@pytest.mark.parametrize("task", ["scam", "phishing"])
def test_same_model_and_no_label_in_prompts(monkeypatch, task):
    from phases.investigator import main

    monkeypatch.setenv("OPENAI_API_KEY", "dummy")
    text = "https://example.invalid/" if task == "phishing" else "Hẹn gặp ngày mai"
    old = config.effective()

    def cli(cmd, **kwargs):
        assert cmd[cmd.index("-m") + 1] == benchmark.MODEL
        assert 'web_search="disabled"' in cmd and 'shell_tool' in cmd
        assert text in kwargs["input"] and "tinnhiemmang" not in kwargs["input"]
        Path(cmd[cmd.index("-o") + 1]).write_text('{"verdict":"LOW_RISK","reasons":[]}')
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    def judge(store, sid, cfg):
        assert cfg is config.effective()
        assert cfg.assistant.model == cfg.assistant.extract_model == benchmark.MODEL
        assert not cfg.assistant.scam_model and not cfg.assistant.allow_web_search
        assert not cfg.analyzers.threat_intel and not cfg.phish_agent.enabled
        att, = store.get_attachments(sid)
        assert att["kind"] == ("url" if task == "phishing" else "text")
        assert att["text"] == text
        return {"verdict": "LOW_RISK"}

    monkeypatch.setattr(benchmark.subprocess, "run", cli)
    monkeypatch.setattr(main, "judge_case", judge)
    with benchmark.isolated_config(benchmark.MODEL) as cfg:
        for system in benchmark.SYSTEMS:
            assert benchmark.predict(system, task, text, cfg) == "LOW_RISK"
    assert config.effective() is old
    assert not Path(cfg.assistant.db_path).exists()


def test_resume_retries_only_failures_and_keeps_models_separate(tmp_path, monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "dummy")
    monkeypatch.setattr(benchmark.shutil, "which", lambda _: "codex")
    monkeypatch.setattr(benchmark, "DATA", tmp_path)
    monkeypatch.setattr(benchmark, "HERE", tmp_path)
    case, = prepare.build([("ext_anti", "Hẹn gặp", 0)])
    (tmp_path / "scam.jsonl").write_text(json.dumps(case))
    calls = []

    def predict(system, task, text, cfg):
        calls.append(system)
        if len(calls) == 1:
            raise TimeoutError
        return "LOW_RISK"

    monkeypatch.setattr(benchmark, "predict", predict)
    monkeypatch.setattr(sys, "argv", ["benchmark.py", "scam", "--limit", "1"])
    benchmark.main()
    benchmark.main()
    assert calls == ["codex", "safeguard", "codex"]
    monkeypatch.setattr(sys, "argv", ["benchmark.py", "scam", "--summary"])
    benchmark.main()
    assert len(calls) == 3
    monkeypatch.setattr(sys, "argv", ["benchmark.py", "scam", "--full", "--model", "second-model"])
    benchmark.main()
    assert len(calls) == 5
    assert len(list(tmp_path.rglob("predictions.jsonl"))) == 2


def test_server_config_uses_shared_search_and_local_provider(monkeypatch, tmp_path):
    import tomllib
    from common.llm import PROVIDERS

    url = "http://127.0.0.1:18888"
    monkeypatch.setenv("SEARXNG_URL", url)
    monkeypatch.setenv("VLLM_API_KEY", "dummy")
    monkeypatch.setitem(PROVIDERS, "vllm", ("http://127.0.0.1:18000/v1", "VLLM_API_KEY"))

    def cli(cmd, **kwargs):
        opts = tomllib.loads("\n".join(cmd[i+1] for i, arg in enumerate(cmd) if arg == "-c"))
        assert opts["web_search"] == "disabled" and opts["model_provider"] == "vllm"
        assert "OPENAI_API_KEY" not in kwargs["env"]
        mcp = opts["mcp_servers"]["searxng"]
        assert mcp["required"] and mcp["env"]["SEARXNG_URL"] == url
        assert mcp["env"]["SEARCH_CACHE_DB"] == cfg.assistant.benchmark_cache_path != cfg.assistant.db_path
        assert Path(mcp["args"][0]).is_file()
        Path(cmd[cmd.index("-o") + 1]).write_text('{"verdict":"LOW_RISK","reasons":[]}')
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(benchmark.subprocess, "run", cli)
    (tmp_path / "search_mcp.py").symlink_to(benchmark.HERE.resolve() / "search_mcp.py")
    monkeypatch.setattr(benchmark, "HERE", tmp_path)
    with benchmark.isolated_config(benchmark.SERVER_MODEL, server=True) as cfg:
        assert cfg.assistant.backend == "vllm" and cfg.assistant.allow_web_search
        assert cfg.phish_agent.llm_model == cfg.phish_agent.mllm_model == cfg.assistant.model
        assert cfg.assistant.cloud_vision_model == cfg.assistant.model
        benchmark.run_codex("test", cfg.assistant.model, "vllm", search_config=cfg.assistant)


def test_shared_responses_survive_model_changes_but_not_errors_or_probes(tmp_path, monkeypatch):
    from common import runtime
    from common.tools import maps, url_reputation, websearch

    monkeypatch.setattr(benchmark, "HERE", tmp_path)
    monkeypatch.setenv("SEARXNG_URL", "http://127.0.0.1:18888")
    monkeypatch.setenv("GOOGLE_PLACE_API_KEY", "dummy")
    monkeypatch.setenv("SAFE_BROWSING_API_KEY", "dummy")
    monkeypatch.setattr(runtime, "_DISK_CACHE_MAX_ROWS", 1)
    calls = []

    def post(url, **kwargs):
        calls.append(url)
        if len(calls) == 1:
            raise TimeoutError
        return SimpleNamespace(status_code=200, raise_for_status=lambda: None, json=lambda: {"places": [{"id": "abc"}]})

    monkeypatch.setattr(url_reputation, "http_post", post)
    monkeypatch.setattr(maps, "http_post", post)
    monkeypatch.setattr(websearch, "_searxng_raw", lambda *a: calls.append("search") or ([{"title": "ok"}], True))
    url = "https://example.invalid/"
    with benchmark.isolated_config("first", server=True) as cfg:
        assert url_reputation.safe_browsing(url)[0] == "tool_error"
        assert url_reputation.safe_browsing(url) == ("no_match", None)
        assert maps.place_search("Hà Nội") == ("ok", [{"id": "abc"}])
        assert websearch.web_search("shop", cfg) == [{"title": "ok"}]
        runtime.cache_set(cfg, "ocr", "image", {"text": "abc"})
        runtime.cache_set(cfg, "probe", "url", {"phish": "first"})
    assert not Path(cfg.assistant.db_path).exists()
    assert len(calls) == 4
    now = runtime.time.time()
    monkeypatch.setattr(runtime.time, "time", lambda: now + 86400)
    with benchmark.isolated_config("second", server=True) as cfg:
        assert runtime.cache_get(cfg, "probe", "url") is None
        assert runtime.cache_get(cfg, "ocr", "image") == {"text": "abc"}
        assert url_reputation.safe_browsing(url) == ("no_match", None)
        assert maps.place_search(" hà  nội ") == ("ok", [{"id": "abc"}])
        assert websearch.web_search("SHOP", cfg) == [{"title": "ok"}]
        assert len(calls) == 4
        monkeypatch.setattr(runtime.time, "time", lambda: now + 8 * 86400)
        assert runtime.cache_get(cfg, "ocr", "image") is None
        assert url_reputation.safe_browsing(url) == ("no_match", None)
        assert len(calls) == 5
