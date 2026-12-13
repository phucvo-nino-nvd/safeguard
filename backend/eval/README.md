# Vietnamese benchmarks

Run from `backend/` with the project virtual environment active. Preparation uses curl and verifies the source files by SHA-256. Generated datasets and predictions stay local.

```sh
python eval/prepare.py
python eval/benchmark.py scam --server --summary
python eval/benchmark.py phishing --server --summary
```

| Task | Dataset | Positive | Negative |
| --- | --- | ---: | ---: |
| Vietnamese Scam Detection | [VI Fraud Bench v2](https://www.kaggle.com/datasets/ngovanhh/vi-fraud-bench-vi/versions/2), three external sets | 772 | 827 |
| Vietnamese Phishing Detection | [PhishVN v5](https://data.mendeley.com/datasets/b97hxbxtpd/5), official test split, Tín Nhiệm Mạng sources | 486 | 2,584 |

Scam examples include generated dialogues. The 1,700 external rows yield 1,599 unique texts after lowercasing and collapsing whitespace for matching. The runner keeps the original text and reports each source separately. Near duplicates may remain. Check upstream terms before sharing the data.

PhishVN is credited to Thai Nguyen Vu and the upstream sources NCSC Tín Nhiệm Mạng, Chống Lừa Đảo and Tranco ([CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)). Preparation drops publisher-listed duplicates and retains only the three Tín Nhiệm Mạng sources. It standardizes schemes to HTTPS because the original scheme reveals collection source.

## Compare SafeGuard with Codex

With web access enabled, SafeGuard uses the same URL intake as the app and includes retrieved page text in the evidence. Offline runs keep the URL alone. Each successful SafeGuard row records Investigator decisions in `action_history`. It includes tool names, execution outcomes, blocked attempts and the reason for a forced finish. It omits arguments and raw responses. The `tools` field counts only executed Investigator calls and excludes automatic checks during extraction.

Both harnesses receive the same cases in content-hash order. Labels and source names are withheld. Predictions require an explicit `--limit N` or `--full` on a paired task. By default only SafeGuard runs. Existing Codex results are read from disk. Use `--systems codex` or `--systems codex,safeguard` to request new Codex predictions. Use `--summary` to read saved results. Running without a task selects the legacy transaction benchmark.

### 700-case comparison

Use `--server --sample-size 350` for each task with each of the two models, `Qwen/Qwen3.5-4B` and `aisingapore/Qwen-SEA-LION-v4-8B-VL`. Both harnesses use the same 700 cases, for 2,800 predictions in total. The selected cases contain 169 positive and 181 negative scam examples, plus 55 phishing and 295 benign URLs.

The sampler ranks case IDs by SHA-256 with seed 42 within each label and rounds the positive count to the nearest whole case. Each subset has its own dataset hash. Use the same `--sample-size` for reports and resumes. With this option, `--full` runs the selected subset. The commands below only read results and print summaries.

```sh
for model in Qwen/Qwen3.5-4B aisingapore/Qwen-SEA-LION-v4-8B-VL; do
  for task in scam phishing; do
    python eval/benchmark.py "$task" --server --model "$model" --sample-size 350 --summary
  done
done
```

### Server mode

Install `eval/requirements.txt`, Chromium for Playwright and the Codex CLI (0.174.0). Set these variables before starting Python.

| Variable | Purpose |
| --- | --- |
| `SEARXNG_URL` | Base URL of a SearXNG instance with JSON search enabled |
| `VLLM_BASE_URL` | OpenAI-compatible vLLM endpoint ending in `/v1` with Chat Completions and Responses support |
| `VLLM_API_KEY` | Credential for that vLLM instance |

`--server` selects `Qwen/Qwen3.5-4B` by default. The served model must support structured output and tool calls. Image requests use vLLM unless you enable OpenRouter below. SafeGuard and Codex share SearXNG and cached search results. Codex gets `web_search` over stdio MCP with hosted search, shell, plugins and subagents disabled. SearXNG forwards queries to upstream search engines. It needs no Tavily key for runtime queries.

#### Text-only vLLM with OpenRouter vision

Use `--server --model Qwen/Qwen3.8-27B --openrouter-vision` to keep Qwen text calls on vLLM and send PhishAgent screenshots and product photos with their prompts to `qwen/qwen3.8-27b` on OpenRouter. This requires `OPENROUTER_API_KEY` for predictions. The flag selects the lowercase OpenRouter model ID and requests reasoning off for image calls. Codex, TypeSafe, OCR and reverse image search keep their existing providers.

The following commands only read results. Use the same flags for reporting and resuming. With this option, the 350 scam cases reuse the 212 text-only cases after checking the saved subset hash. The other 138 scam cases and 350 phishing cases contain URLs. A URL can lead to zero or multiple image calls. The `openrouter_vision_model` field records the configured route, not the number of calls.

```sh
python eval/benchmark.py scam --server --model Qwen/Qwen3.8-27B --openrouter-vision --sample-size 350 --summary
python eval/benchmark.py phishing --server --model Qwen/Qwen3.8-27B --openrouter-vision --sample-size 350 --summary
```

SafeGuard retains its configured tools. It may visit dataset URLs, so use an isolated environment. Optional offline brand retrieval requires its own local assets. TypeSafe, OCR and reputation services need separate credentials and may incur charges. Check tool availability and spending limits before running. The runner does not enforce a dollar cap.

With `--server --parallel-pair`, SafeGuard and Codex start the same case concurrently. The server can batch overlapping model requests. Each harness can issue several calls, so this flag does not enforce a request rate. The runner saves each result immediately and waits for both harnesses before starting the next case. The default is sequential. Use the same mode when comparing latency.

#### External API cache

Server runs reuse successful lookups for seven days across tasks, models and restarts. The private SQLite cache at `eval/runs/.cache/external.sqlite` covers web search, Jina Reader, URL reputation, geocoding, Places, reverse image search, Datalab OCR and TypeSafe. TypeSafe reuse requires the same classifier, evidence, task and questions. Sessions, PhishAgent assessments and final verdicts stay separate.

Cache keys are hashed. Responses can contain sensitive text, so keep the cache private. For a fresh comparison, move the whole `eval/runs/` directory aside after stopping all runs. Later runs may be faster because of cache hits. Report this when comparing latency.

### Static mode

Omitting `--server` selects the OpenAI API with `OPENAI_API_KEY` and `gpt-6-luna` by default. Predictions incur charges. Codex has no web access. SafeGuard uses the extractor, rules, local domain checks and investigator with the secondary classifier, live web and threat feeds disabled. Phishing measures URL strings only. Use the same mode and `--model` for prediction and reporting.

## Read results

Each model has two result files, `codex.jsonl` and `safeguard.jsonl`. The runner appends attempts and scores the latest attempt per case for the matching model, task and dataset hash. Repeating a run skips completed predictions and retries errors. To evaluate a new SafeGuard version on the same cases, move only `safeguard.jsonl` aside before starting.

For the existing 212 text cases, the runner reuses the fixed case IDs in `codex.jsonl` and checks their dataset hash. Use the command below to print the scores without calling a model or writing files. An explicit `--sample-size` selects a separate stratified sample, with the reuse exception described above for OpenRouter vision.

```sh
python eval/benchmark.py scam --server --model Qwen/Qwen3.8-27B --summary
```

- Server results go directly in `runs/<model name>/`, for example `runs/Qwen3.8-27B/`.
- Static results stay in `runs/static/<model>/<task>-<dataset hash>/`.
- New SafeGuard rows include the verdict before verification, reason and grounded citation counts, tool names, rule IDs and verifier adjustments. They omit message text, quotes and tool arguments.
- `--summary` scores completed pairs only. Report paired coverage, errors, F1, recall, false positive rate and median latency together.
- HIGH_RISK and SUSPICIOUS count as alerts. VERIFICATION_REQUIRED and LOW_RISK count as no alert. The review count tracks VERIFICATION_REQUIRED separately.
- `f1_delta` is SafeGuard F1 minus Codex F1. Its 95% interval uses 2,000 paired bootstrap resamples stratified by class. An interval spanning zero leaves the direction uncertain. Similar templates may make this interval too narrow.

The historical transaction benchmark still uses `cases.jsonl` and `results.jsonl`. Inspect it with `python eval/benchmark.py --summary` and `python eval/metrics.py`.
