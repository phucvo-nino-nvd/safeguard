import hashlib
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


def test_stratified_sample_is_stable_and_reports_separately(tmp_path, monkeypatch, capsys):
    cases = prepare.build([("ext_anti", f"case {i}", int(i < 3)) for i in range(10)])
    sample = benchmark.stratified_sample(cases, 6)
    assert sample == benchmark.stratified_sample(cases[::-1], 6)
    assert len({c["id"] for c in sample}) == 6 and sum(c["y"] for c in sample) == 2
    monkeypatch.setattr(benchmark, "DATA", tmp_path)
    monkeypatch.setattr(benchmark, "HERE", tmp_path)
    (tmp_path / "scam.jsonl").write_text("\n".join(map(json.dumps, cases)))
    reports = []
    for model, size in [("first", 6), ("second", 6), ("first", None)]:
        args = ["benchmark.py", "scam", "--server", "--model", model, "--summary"]
        monkeypatch.setattr(sys, "argv", args + (["--sample-size", str(size)] if size else []))
        benchmark.main()
        reports.append(json.loads(capsys.readouterr().out.split("\n", 1)[1]))
    assert sorted(r["all"]["total"] for r in reports) == [6, 6, 10]
    assert len({r["dataset"] for r in reports if r["all"]["total"] == 6}) == 1
    assert not (tmp_path / "runs").exists()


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


def test_server_reuses_fixed_codex_cases_and_only_runs_safeguard(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(benchmark, "HERE", tmp_path)
    monkeypatch.setattr(benchmark, "DATA", tmp_path)
    monkeypatch.setattr(benchmark.shutil, "which", lambda _: None)
    for key in ("VLLM_API_KEY", "VLLM_BASE_URL", "SEARXNG_URL"):
        monkeypatch.setenv(key, "dummy")
    folder = tmp_path / "runs" / "Qwen3.8-27B"
    folder.mkdir(parents=True)
    cases = prepare.build([("ext_anti", f"test {i}", i % 2) for i in range(3)])
    (tmp_path / "scam.jsonl").write_text("\n".join(map(json.dumps, cases)))
    model = "Qwen/Qwen3.8-27B"
    chosen = cases[1:]
    digest = hashlib.sha256(json.dumps(chosen, sort_keys=True, ensure_ascii=False).encode()).hexdigest()[:12]
    rows = [dict(system="codex", id=c["id"], model=model, task="scam", dataset=digest,
                 fixed_subset=True, thinking=False, verdict="LOW_RISK", seconds=1) for c in chosen]
    baseline = folder / "codex.jsonl"
    baseline.write_text("\n".join(map(json.dumps, rows)))
    before = baseline.read_bytes()
    calls = []
    monkeypatch.setattr(benchmark, "predict", lambda system, task, text, *_: calls.append((system, text)) or "LOW_RISK")
    cmd = ["benchmark.py", "scam", "--server", "--model", model]
    monkeypatch.setattr(sys, "argv", cmd + ["--full"])
    benchmark.main()
    benchmark.main()
    assert calls == [("safeguard", c["scenario"]) for c in chosen]
    assert baseline.read_bytes() == before
    assert set(folder.iterdir()) == {baseline, folder / "safeguard.jsonl"}
    assert not list(benchmark.saved_rows(folder, "codex", "other/Qwen3.8-27B", "scam"))
    assert not list(benchmark.saved_rows(folder, "codex", model, "phishing"))
    capsys.readouterr()
    monkeypatch.setattr(sys, "argv", cmd + ["--summary"])
    benchmark.main()
    report = json.loads(capsys.readouterr().out.split("\n", 1)[1])
    assert report["all"]["paired"] == report["all"]["total"] == 2
    assert not (tmp_path / "runs" / "server").exists()


def test_server_reruns_both_systems_when_saved_rows_used_thinking(tmp_path, monkeypatch):
    monkeypatch.setattr(benchmark, "HERE", tmp_path)
    monkeypatch.setattr(benchmark, "DATA", tmp_path)
    monkeypatch.setattr(benchmark.shutil, "which", lambda _: "/usr/bin/codex")
    for key in ("VLLM_API_KEY", "VLLM_BASE_URL", "SEARXNG_URL"):
        monkeypatch.setenv(key, "dummy")
    folder = tmp_path / "runs" / "Qwen3.8-27B"
    folder.mkdir(parents=True)
    cases = prepare.build([("ext_anti", f"test {i}", i % 2) for i in range(2)])
    (tmp_path / "scam.jsonl").write_text("\n".join(map(json.dumps, cases)))
    model = "Qwen/Qwen3.8-27B"
    digest = hashlib.sha256(json.dumps(cases, sort_keys=True, ensure_ascii=False).encode()).hexdigest()[:12]
    for system in metrics.SYSTEMS:
        rows = [dict(system=system, id=c["id"], model=model, task="scam", dataset=digest,
                     fixed_subset=True, verdict="LOW_RISK", seconds=1) for c in cases]
        (folder / f"{system}.jsonl").write_text("\n".join(map(json.dumps, rows)) + "\n")
    calls = []
    monkeypatch.setattr(benchmark, "predict", lambda system, task, text, cfg, *_: calls.append((system, cfg.assistant.thinking)) or "LOW_RISK")
    monkeypatch.setattr(sys, "argv", ["benchmark.py", "scam", "--server", "--model", model, "--full",
                                      "--systems", "safeguard,codex"])
    benchmark.main()
    assert sorted(calls) == [("codex", False)] * 2 + [("safeguard", False)] * 2
    new = [json.loads(l) for l in (folder / "codex.jsonl").read_text().splitlines()[2:]]
    assert len(new) == 2 and all(r["thinking"] is False for r in new)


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


def test_online_phishing_keeps_page_in_original_evidence(monkeypatch):
    from common.tools import web_live
    from phases.investigator import main

    url = "https://example.invalid/login?ref=case"
    body = "Thông báo đăng nhập https://other.invalid/"
    monkeypatch.setattr(web_live, "page_text", lambda href, cfg: body if href == url else None)

    def judge(store, sid, cfg):
        att, = store.get_attachments(sid)
        artifact = json.loads(store.get_artifact_json(sid, att["artifact_id"]))
        assert att["text"] == artifact["body_text"] == f"{url}\n{body}"
        assert artifact["urls"][0]["href"] == url
        return {"verdict": "LOW_RISK"}

    monkeypatch.setattr(main, "judge_case", judge)
    with benchmark.isolated_config(benchmark.MODEL) as cfg:
        cfg.assistant.allow_web_search = True
        benchmark.predict("safeguard", "phishing", url, cfg)


def test_safeguard_audit_explains_downgrades_without_logging_content(tmp_path, monkeypatch):
    from phases.investigator import main

    text = "private message"
    monkeypatch.setattr(main, "judge_case", lambda *args: {
        "raw_verdict": "HIGH_RISK", "verdict": "VERIFICATION_REQUIRED",
        "reasons": [{"quote": text, "grounded": False}], "tools_called": ["web_search"],
        "action_history": [{"name": "web_search", "status": "executed"}, {"name": "finish", "status": "selected"}],
        "rule_findings": ["SCAM_BANK_OTP"], "floors_applied": ["no grounded reason"],
    })
    with benchmark.isolated_config(benchmark.MODEL) as cfg:
        benchmark.run_pairs("scam", [{"id": "test", "scenario": text, "source": "ext_anti", "y": 0}],
                            {}, tmp_path, cfg, digest="aaa", systems=("safeguard",))
    path = tmp_path / "safeguard.jsonl"
    row = json.loads(path.read_text())
    assert row["raw_verdict"] == "HIGH_RISK" and row["verdict"] == "VERIFICATION_REQUIRED"
    assert row["grounded_count"] == 0 and row["reason_count"] == 1
    assert row["tools"] == ["web_search"] and text not in path.read_text()
    assert [event["name"] for event in row["action_history"]] == ["web_search", "finish"]
    assert row["cache_hits"] == {} and row["investigator_usage"] == {}


def test_resume_retries_only_failures_and_keeps_models_separate(tmp_path, monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "dummy")
    monkeypatch.setattr(benchmark.shutil, "which", lambda _: "codex")
    monkeypatch.setattr(benchmark, "DATA", tmp_path)
    monkeypatch.setattr(benchmark, "HERE", tmp_path)
    case, = prepare.build([("ext_anti", "Hẹn gặp", 0)])
    (tmp_path / "scam.jsonl").write_text(json.dumps(case))
    calls = []

    def predict(system, task, text, cfg, audit):
        calls.append(system)
        if len(calls) == 1:
            raise TimeoutError
        return "LOW_RISK"

    monkeypatch.setattr(benchmark, "predict", predict)
    monkeypatch.setattr(sys, "argv", ["benchmark.py", "scam", "--limit", "1", "--systems", "codex,safeguard"])
    benchmark.main()
    benchmark.main()
    assert calls == ["codex", "safeguard", "codex"]
    monkeypatch.setattr(sys, "argv", ["benchmark.py", "scam", "--summary"])
    benchmark.main()
    assert len(calls) == 3
    monkeypatch.setattr(sys, "argv", ["benchmark.py", "scam", "--full", "--model", "second-model", "--systems", "codex,safeguard"])
    benchmark.main()
    assert len(calls) == 5
    for name in metrics.SYSTEMS:
        assert len(list(tmp_path.rglob(f"{name}.jsonl"))) == 2


def test_parallel_pair_saves_both_results_and_retries_only_failed_side(tmp_path, monkeypatch):
    from threading import Barrier

    cfg = config.Config()
    cases = prepare.build([("ext_anti", f"test {i}", 0) for i in range(4)])
    results = {}
    both = Barrier(2, timeout=5)

    def predict(system, task, text, cfg, audit):
        both.wait()
        if system == "codex":
            raise TimeoutError
        return "LOW_RISK"

    monkeypatch.setattr(benchmark, "predict", predict)
    with pytest.raises(SystemExit, match="3 consecutive codex errors"):
        benchmark.run_pairs("scam", cases, results, tmp_path, cfg, digest="aaa", systems=metrics.SYSTEMS, parallel_pair=True)
    saved = [json.loads(line) for path in tmp_path.glob("*.jsonl") for line in path.read_text().splitlines()]
    assert len(saved) == len(results) == 6
    assert all(results["safeguard", c["id"]]["verdict"] == "LOW_RISK" for c in cases[:3])
    calls = []
    monkeypatch.setattr(benchmark, "predict", lambda s, *a: calls.append(s) or "LOW_RISK")
    benchmark.run_pairs("scam", cases, results, tmp_path, cfg, digest="aaa", systems=metrics.SYSTEMS, parallel_pair=True)
    assert calls.count("codex") == 4 and calls.count("safeguard") == 1
    assert len(results) == 8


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
        assert opts["model_reasoning_effort"] == "none"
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


def test_openrouter_vision_routes_only_images_and_uses_separate_keys(monkeypatch, tmp_path):
    from common import llm
    from common.tools import vision_inspect
    from common.tools.phish_agent import agent

    monkeypatch.setattr(benchmark, "HERE", tmp_path)
    monkeypatch.setenv("SEARXNG_URL", "http://localhost:18888")
    monkeypatch.setenv("VLLM_API_KEY", "local")
    monkeypatch.setenv("OPENROUTER_API_KEY", "cloud")
    monkeypatch.setitem(llm.PROVIDERS, "vllm", ("http://localhost:8082/v1", "VLLM_API_KEY"))
    sent = []

    def post(url, *, headers, json, **kwargs):
        sent.append((url, headers["Authorization"], json))
        content = '{"item_detected":"phone"}' if "response_format" in json else "Example"
        return SimpleNamespace(status_code=200, raise_for_status=lambda: None,
                               json=lambda: {"choices": [{"message": {"content": content}}]})

    monkeypatch.setattr(llm, "http_post", post)
    monkeypatch.setattr(vision_inspect, "http_post", post)
    monkeypatch.setattr(vision_inspect, "prepare_vision_image", lambda data: (data, "image/png"))
    model = "Qwen/Qwen3.8-27B"
    with benchmark.isolated_config(model, server=True, openrouter_vision=True) as cfg:
        assert cfg.phish_agent.mllm_model == cfg.assistant.cloud_vision_model == model.lower()
        assert cfg.assistant.model == cfg.assistant.extract_model == cfg.phish_agent.llm_model == model
        agent.text_brand_extractor("https://shop.example/", "Shop", "", cfg)
        agent.image_brand_extractor(b"png", cfg)
        agent.recheck(b"png", "Shop", cfg)
        assert vision_inspect.inspect_product_image(b"png", "", cfg)["status"] == "ok"
        agent.target_brand_checker("Shop", [], [], cfg)
        assert len(sent) == 5
        for i, (url, key, body) in enumerate(sent):
            if i in (1, 2, 3):
                assert url == "https://openrouter.ai/api/v1/chat/completions" and key == "Bearer cloud"
                assert body["model"] == model.lower() and body["reasoning"] == {"enabled": False}
                assert body["messages"][-1]["content"][1]["type"] == "image_url"
            else:
                assert url == "http://localhost:8082/v1/chat/completions" and key == "Bearer local"
                assert body["model"] == model and "reasoning" not in body
        monkeypatch.delenv("OPENROUTER_API_KEY")
        with pytest.raises(RuntimeError, match="OPENROUTER_API_KEY"):
            agent.image_brand_extractor(b"png", cfg)
        assert vision_inspect.inspect_product_image(b"png", "", cfg)["status"] == "not_checked"
        assert len(sent) == 5
    with benchmark.isolated_config(model, server=True) as cfg:
        agent.image_brand_extractor(b"png", cfg)
        assert sent[-1][1] == "Bearer local" and sent[-1][2]["model"] == model


def test_openrouter_vision_expands_only_missing_cases(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(benchmark, "HERE", tmp_path)
    monkeypatch.setattr(benchmark, "DATA", tmp_path)
    for key in ("VLLM_API_KEY", "VLLM_BASE_URL", "SEARXNG_URL"):
        monkeypatch.setenv(key, "dummy")
    model = "Qwen/Qwen3.8-27B"
    root = tmp_path / "runs" / "Qwen3.8-27B"
    root.mkdir(parents=True)
    cases = prepare.build([("ext_anti", "text", 0), ("ext_anti", "https://example.invalid", 1)])
    (tmp_path / "scam.jsonl").write_text("\n".join(map(json.dumps, cases)))
    saved = cases[:1]
    digest = hashlib.sha256(json.dumps(saved, sort_keys=True, ensure_ascii=False).encode()).hexdigest()[:12]
    for system in metrics.SYSTEMS:
        row = dict(system=system, id=saved[0]["id"], model=model, task="scam", dataset=digest,
                   fixed_subset=True, thinking=False, verdict="LOW_RISK", seconds=1)
        (root / f"{system}.jsonl").write_text(json.dumps(row) + "\n")
    calls = []
    monkeypatch.setattr(benchmark, "predict", lambda s, t, text, *_: calls.append((s, text)) or "LOW_RISK")
    cmd = ["benchmark.py", "scam", "--server", "--model", model, "--openrouter-vision", "--sample-size", "2"]
    monkeypatch.setattr(sys, "argv", cmd + ["--full"])
    with pytest.raises(SystemExit):
        benchmark.main()
    assert "OPENROUTER_API_KEY" in capsys.readouterr().err and not calls
    monkeypatch.setenv("OPENROUTER_API_KEY", "dummy")
    benchmark.main()
    benchmark.main()
    assert calls == [("safeguard", cases[1]["scenario"])]
    rows = list(benchmark.saved_rows(root, "safeguard", model, "scam"))
    assert len(rows) == 2 and rows[1]["openrouter_vision_model"] == model.lower()
    assert len((root / "codex.jsonl").read_text().splitlines()) == 1


def test_openrouter_image_stream_and_truncated_brand_response(monkeypatch, tmp_path):
    from contextlib import nullcontext
    from common import llm
    from common.tools.phish_agent import agent

    monkeypatch.setattr(benchmark, "HERE", tmp_path)
    monkeypatch.setenv("SEARXNG_URL", "http://localhost:18888")
    monkeypatch.setenv("OPENROUTER_API_KEY", "cloud")
    monkeypatch.delenv("VLLM_API_KEY", raising=False)

    def post(url, *, stream, headers, **kwargs):
        assert url == "https://openrouter.ai/api/v1/chat/completions"
        assert headers["Authorization"] == "Bearer cloud"
        if stream:
            lines = [b'data: {"choices":[{"delta":{"content":"ok"}}]}', b'data: [DONE]']
            return nullcontext(SimpleNamespace(raise_for_status=lambda: None, iter_lines=lambda: iter(lines)))
        choice = {"finish_reason": "length", "message": {"content": "partial"}}
        return SimpleNamespace(raise_for_status=lambda: None, json=lambda: {"choices": [choice]})

    monkeypatch.setattr(llm, "http_post", post)
    with benchmark.isolated_config("Qwen/Qwen3.8-27B", server=True, openrouter_vision=True) as cfg:
        client = llm.LlmClient(cfg)
        messages = [{"role": "user", "content": [{"type": "image_url", "image_url": {"url": "data:image/png;base64,cG5n"}}]}]
        assert list(client.stream(messages))[0] == ("token", "ok")
        with pytest.raises(RuntimeError, match="Incomplete"):
            agent.image_brand_extractor(b"png", cfg)
        assert client.chat([{"role": "user", "content": "text"}]).error


def test_safeguard_audit_keeps_usage_and_cache_per_sample_even_on_error(tmp_path, monkeypatch):
    from langchain_core.language_models.fake_chat_models import GenericFakeChatModel
    from langchain_core.messages import AIMessage
    from common import runtime
    from phases.investigator import main

    def fake(store, sid, cfg):
        reply = AIMessage(content="x", usage_metadata={"input_tokens": 3, "output_tokens": 2, "total_tokens": 5},
                          response_metadata={"model_name": "m"})
        GenericFakeChatModel(messages=iter([reply])).invoke("hi")
        runtime._count_hit("lookup.virustotal")
        if store.get_attachments(sid)[0]["text"] == "boom":
            raise RuntimeError("boom")
        return {"raw_verdict": "LOW_RISK", "verdict": "LOW_RISK", "reasons": [], "tools_called": [],
                "action_history": [], "rule_findings": [], "floors_applied": []}

    monkeypatch.setattr(main, "judge_case", fake)
    cases = [{"id": i, "scenario": i, "source": "ext_anti", "y": 0} for i in ("one", "boom")]
    with benchmark.isolated_config(benchmark.MODEL) as cfg:
        benchmark.run_pairs("scam", cases, {}, tmp_path, cfg, digest="aaa", systems=("safeguard",))
    rows = [json.loads(line) for line in (tmp_path / "safeguard.jsonl").read_text().splitlines()]
    assert [r.get("error") for r in rows] == [None, "RuntimeError"]
    for r in rows:
        assert r["cache_hits"] == {"lookup.virustotal": 1}
        assert r["investigator_usage"]["m"]["output_tokens"] == 2


def test_codex_audit_keeps_usage_and_tools_even_on_error(monkeypatch):
    replies = iter([{"verdict": "LOW_RISK", "usage": {"output_tokens": 3}, "tools": ["web_search"], "error": None},
                    {"usage": {"output_tokens": 5}, "error": "turn failed"}])
    monkeypatch.setattr(benchmark, "run_codex", lambda *a, **k: next(replies))
    with benchmark.isolated_config(benchmark.MODEL) as cfg:
        row = {}
        assert benchmark.predict("codex", "scam", "Hẹn gặp ngày mai", cfg, row) == "LOW_RISK"
        assert row == {"usage": {"output_tokens": 3}, "tools": ["web_search"]}
        row = {}
        with pytest.raises(RuntimeError):
            benchmark.predict("codex", "scam", "Hẹn gặp ngày mai", cfg, row)
        assert row == {"usage": {"output_tokens": 5}, "tools": []}
