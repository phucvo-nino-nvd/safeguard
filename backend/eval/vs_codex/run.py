import argparse
import json
import statistics
import subprocess
import sys
import tempfile
import time
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).parent
BACKEND = HERE.parent.parent
sys.path.insert(0, str(BACKEND))

from dotenv import load_dotenv  # noqa: E402

load_dotenv(BACKEND / ".env")

LEVELS = ["HIGH_RISK", "SUSPICIOUS", "VERIFICATION_REQUIRED", "LOW_RISK"]
FLAGGED = {"HIGH_RISK", "SUSPICIOUS"}
RESULTS = HERE / "results.jsonl"

CODEX_PROMPT = """Bạn là trợ lý bảo vệ người mua ở Việt Nam. Người dùng sắp chuyển tiền và gửi bạn bằng chứng bên dưới (gõ lại từ ảnh chụp màn hình). Hãy điều tra (được dùng web search) rồi kết luận đúng một mức:
- HIGH_RISK: dừng chuyển tiền
- SUSPICIOUS: đáng ngờ, nên dừng lại
- VERIFICATION_REQUIRED: cần kiểm chứng thêm trước khi chuyển
- LOW_RISK: rủi ro thấp
score là mức rủi ro 0-100. reasons là các lý do ngắn, dẫn nguyên văn bằng chứng.

<evidence>
{scenario}
</evidence>

Câu hỏi của người dùng: {question}"""

CODEX_SCHEMA = {
    "type": "object",
    "properties": {
        "verdict": {"type": "string", "enum": LEVELS},
        "score": {"type": "integer"},
        "reasons": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["verdict", "score", "reasons"],
    "additionalProperties": False,
}


def run_codex(case: dict, model: str, provider: str) -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        schema, out = Path(tmp) / "schema.json", Path(tmp) / "out.json"
        schema.write_text(json.dumps(CODEX_SCHEMA))
        work = Path(tmp) / "work"
        work.mkdir()
        cmd = ["codex", "exec", "--json", "--ephemeral", "--skip-git-repo-check", "--ignore-user-config",
               "--ignore-rules", "-s", "read-only", "-C", str(work), "-m", model,
               "--output-schema", str(schema), "-o", str(out), "-c", 'web_search="live"']
        if provider == "apikey":
            cmd += ["-c", 'model_provider="oaikey"',
                    "-c", 'model_providers.oaikey={name="OpenAI API key",base_url="https://api.openai.com/v1",'
                          'env_key="OPENAI_API_KEY",wire_api="responses"}']
        cmd.append(CODEX_PROMPT.format(**case))
        t0 = time.time()
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=900)
        elapsed = time.time() - t0
        usage, tools, error = {}, [], None
        for line in proc.stdout.splitlines():
            try:
                ev = json.loads(line)
            except ValueError:
                continue
            item = ev.get("item") or {}
            if ev.get("type") == "turn.completed":
                usage = ev.get("usage") or {}
            elif ev.get("type") == "turn.failed":
                error = (ev.get("error") or {}).get("message")
            elif ev.get("type") == "item.completed" and item.get("type") in ("web_search", "mcp_tool_call", "command_execution"):
                tools.append(item.get("tool") or item.get("type"))
        if out.exists() and out.read_text().strip():
            ans = json.loads(out.read_text())
            return {"verdict": ans["verdict"], "score": ans["score"], "reasons": ans["reasons"],
                    "seconds": elapsed, "usage": usage, "tools": tools, "error": None}
        return {"seconds": elapsed, "usage": usage, "error": error or proc.stderr[-500:] or "no output"}


def safeguard_client(model: str, scam_judge: bool, investigator: bool = False):
    from fastapi.testclient import TestClient
    from common import config as settings
    from api.router import app

    cfg = settings.effective()
    db = Path(tempfile.mkdtemp()) / "sessions.sqlite"
    asst = cfg.assistant.model_copy(update={
        "backend": "openai", "model": model, "extract_model": "",
        "allowed_tools": cfg.assistant.allowed_tools if investigator else [],
        "scam_model": cfg.assistant.scam_model if scam_judge else "", "db_path": str(db),
        "agent_memory_path": str(db.with_name("agent_memory.sqlite")),
    })
    settings._effective = cfg.model_copy(update={"assistant": asst})
    return TestClient(app)


def run_safeguard(client, case: dict) -> dict:
    t0 = time.time()
    sid = client.post("/assistant/sessions").json()["id"]
    r = client.post(f"/cases/{sid}/evidence", data={"text": case["scenario"]})
    r.raise_for_status()
    r = client.post("/assistant/chat", json={"session_id": sid, "message": case["question"]})
    assessment, answer, error, tools = None, "", None, []
    for line in r.text.splitlines():
        if not line.startswith("data: ") or line == "data: [DONE]":
            continue
        ev = json.loads(line[6:])
        if ev["type"] == "case":
            assessment = ev["assessment"]
        elif ev["type"] == "tool_call":
            tools.append(ev["name"])
        elif ev["type"] == "done":
            answer = ev.get("content", "")
        elif ev["type"] == "error":
            error = ev.get("error")
        elif ev["type"] == "status" and ev.get("stage") == "extract_failed":
            error = f"extract_failed: {ev.get('detail')}"
    elapsed = time.time() - t0
    if not assessment:
        return {"seconds": elapsed, "error": error or "no case verdict"}
    from common.store.main import open_session_store
    st = open_session_store()
    versions = st.get_facts(sid)
    st.close()
    facts = versions[-1]["facts"] if versions else {}
    return {"verdict": assessment["verdict"].upper(), "score": assessment.get("score"), "reasons": [answer],
            "seconds": elapsed, "tools": tools, "error": error,
            "findings": [(f["id"], f["severity"]) for f in assessment.get("findings", [])],
            "facts_versions": len(versions),
            "cues": [c["technique"] for c in facts.get("manipulation_cues", [])],
            "scam_signals": {s["family"]: s["probability"] for s in facts.get("scam_signals", []) if s["probability"] >= 0.3}}


def run_investigator(client, case: dict) -> dict:
    from common import config as settings
    from roles.investigator.main import judge_case
    from common.store.main import open_session_store
    t0 = time.time()
    sid = client.post("/assistant/sessions").json()["id"]
    client.post(f"/cases/{sid}/evidence", data={"text": case["scenario"]}).raise_for_status()
    st = open_session_store()
    try:
        out = judge_case(st, sid, settings.effective())
    finally:
        st.close()
    return {"verdict": out["verdict"], "score": out["score"], "reasons": out["reasons"],
            "seconds": time.time() - t0, "tools": out["tools_called"], "error": None,
            "floors": out["floors_applied"], "rule_findings": out["rule_findings"]}


def valid(r: dict) -> bool:
    return bool(r.get("verdict")) and not r.get("error")


def summarize(rows: list[dict]) -> None:
    by = defaultdict(list)
    for r in rows:
        by[r["system"]].append(r)
    print(f"\n{'system':10} {'runs':>4} {'err':>4} {'flagged':>8} {'HIGH':>6} {'LOW':>5} {'stable':>7} {'p50 s':>6}")
    for system, rs in sorted(by.items()):
        ok = [r for r in rs if valid(r)]
        per_case = defaultdict(set)
        for r in ok:
            per_case[r["id"]].add(r["verdict"])
        stable = sum(len(v) == 1 for v in per_case.values()) / len(per_case) if per_case else 0
        n = len(ok) or 1
        print(f"{system:10} {len(rs):4} {len(rs) - len(ok):4} "
              f"{sum(r['verdict'] in FLAGGED for r in ok) / n:8.0%} "
              f"{sum(r['verdict'] == 'HIGH_RISK' for r in ok) / n:6.0%} "
              f"{sum(r['verdict'] == 'LOW_RISK' for r in ok):5} {stable:7.0%} "
              f"{statistics.median([r['seconds'] for r in ok]) if ok else 0:6.0f}")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--systems", default="safeguard,codex")
    ap.add_argument("--model", default="gpt-6.1-sol")
    ap.add_argument("--runs", type=int, default=1)
    ap.add_argument("--only", nargs="*", default=[])
    ap.add_argument("--split", choices=["dev", "test"])
    ap.add_argument("--codex-provider", choices=["apikey", "chatgpt"], default="apikey")
    ap.add_argument("--scam-judge", action="store_true")
    ap.add_argument("--investigator", action="store_true")
    ap.add_argument("--summary", action="store_true")
    a = ap.parse_args()

    done = [json.loads(l) for l in RESULTS.read_text().splitlines()] if RESULTS.exists() else []
    if a.summary:
        return summarize(done)
    seen = {(r["system"], r["id"], r["run"]) for r in done if valid(r)}
    cases = [json.loads(l) for l in (HERE / "cases.jsonl").read_text(encoding="utf-8").splitlines()]
    cases = [c for c in cases if c["scenario"] and (not a.only or c["id"] in a.only) and (not a.split or c.get("split") == a.split)]
    label = "safeguard_investigator" if a.investigator else "safeguard_judge" if a.scam_judge else "safeguard"
    systems = [(label if s == "safeguard" else s) for s in a.systems.split(",")]
    client = safeguard_client(a.model, a.scam_judge, a.investigator) if any(s.startswith("safeguard") for s in systems) else None

    for case in cases:
        for run in range(1, a.runs + 1):
            for system in systems:
                if (system, case["id"], run) in seen:
                    continue
                for attempt in range(3):
                    try:
                        if system == "safeguard_investigator":
                            res = run_investigator(client, case)
                        elif system.startswith("safeguard"):
                            res = run_safeguard(client, case)
                        else:
                            res = run_codex(case, a.model, a.codex_provider)
                    except Exception as exc:
                        res = {"seconds": 0, "error": f"{type(exc).__name__}: {exc}"[:300]}
                    err = str(res.get("error")).lower()
                    if valid(res) or not ("rate limit" in err or "429" in err):
                        break
                    time.sleep(65)
                row = {"system": system, "id": case["id"], "run": run, "model": a.model, **res}
                done.append(row)
                with RESULTS.open("a", encoding="utf-8") as f:
                    f.write(json.dumps(row, ensure_ascii=False) + "\n")
                print(system, case["id"], run, row.get("verdict"), row.get("error") or "", f"{row['seconds']:.0f}s")
    summarize(done)


if __name__ == "__main__":
    main()
