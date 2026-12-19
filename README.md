<div align="center">
  <img src="frontend/public/logo.png" width="85" height="85" alt="">
  <h1>SafeGuard</h1>
</div>

<p align="center">
  <b>A Vietnamese-language assistant for checking a transaction before sending money.</b>
  SafeGuard reads the conversation, checks the seller's claims against the available evidence,
  and shows which messages, links, or parts of a screenshot support its assessment.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/python-3.12%2B-3776AB?style=flat-square&amp;logo=python&amp;logoColor=white" alt="Python 3.12+">
  <img src="https://img.shields.io/badge/api-FastAPI-009688?style=flat-square&amp;logo=fastapi&amp;logoColor=white" alt="FastAPI">
  <img src="https://img.shields.io/badge/web-Next.js%2015-000000?style=flat-square&amp;logo=next.js&amp;logoColor=white" alt="Next.js 15">
  <img src="https://img.shields.io/badge/auth-Clerk-6C47FF?style=flat-square&amp;logo=clerk&amp;logoColor=white" alt="Clerk">
  <img src="https://img.shields.io/badge/llm-OpenRouter-6467F2?style=flat-square" alt="OpenRouter">
  <img src="https://img.shields.io/badge/agent-LangGraph-1C3C3C?style=flat-square&amp;logo=langgraph&amp;logoColor=white" alt="LangGraph">
</p>

## Workflow

[![SafeGuard workflow from a user request through extraction and investigation to a cited reply](docs/figures/overview.svg)](docs/figures/overview.pdf)


## Overview and Core Value Proposition

A buyer finds a phone on a familiar marketplace. The seller asks for a 500,000 VND deposit
within ten minutes to hold it. The buyer can inspect the phone tomorrow. Even if the listing
is on the marketplace's official domain, who will receive the deposit, and what protection
does the buyer have if the seller disappears?

SafeGuard treats the listing, the seller's messages, and the payment QR code as evidence in
one case. It can compare the amount in the chat with the amount encoded in the QR code,
check the recipient account against available reports, and point out where the seller set
the deadline. The buyer can inspect the original wording behind each finding.

The case stays open in the conversation. A follow-up question can reuse the saved assessment.
When the buyer adds a new message or payment request, SafeGuard updates the facts and
reassesses the transaction.

## Key Features

- **Evidence from several sources.** Paste a chat or URL, upload an email or screenshot, or
  attach a call recording. SafeGuard can read Vietnamese text, transcribe audio, and decode VietQR.
- **Risk highlights at the source.** Hover over a marked phrase, link, or screenshot region to
  see which rule it triggered. Follow a citation in the reply to inspect the supporting evidence.
- **Checks beyond the listing.** Depending on the available tools, SafeGuard can search for
  earlier uses of a product photo, compare prices, look up a business, and check a site's identity.
- **Follow-up questions.** Ask what is still uncertain or add evidence to the same case.
  The fact extractor can reuse earlier facts whose quotes still match the evidence.

## Benchmark

The results below use a 212-case text-only subset of
[VI Fraud Bench v2](https://www.kaggle.com/datasets/ngovanhh/vi-fraud-bench-vi/versions/2).
After text deduplication, the selected cases come from its external evaluation sets
`ext_anti` (131), `ext_thormia` (66) and `ext_phishvn` (15), which contain Vietnamese
call transcripts and SMS.

<table>
  <thead>
    <tr>
      <th rowspan="2" align="left">Harness</th>
      <th rowspan="2" align="left">Model</th>
      <th colspan="6">VI Fraud Bench v2 · 212 text-only cases</th>
    </tr>
    <tr>
      <th>ACC</th><th>F1</th><th>Precision</th><th>Recall</th><th>AUC</th><th>False alarms ↓</th>
    </tr>
  </thead>
  <tbody>
    <tr>
      <td>Codex CLI</td><td>Qwen3.8-27B</td>
      <td align="center">65.57</td><td align="center">62.94</td><td align="center">50.82</td>
      <td align="center">82.67</td><td align="center">78.70</td><td align="center">43.80</td>
    </tr>
    <tr>
      <td><i>SafeGuard</i></td><td>Qwen3.8-27B</td>
      <td align="center"><b>93.87</b></td><td align="center"><b>90.91</b></td><td align="center"><b>95.59</b></td>
      <td align="center"><b>86.67</b></td><td align="center"><b>95.87</b></td><td align="center"><b>2.19</b></td>
    </tr>
  </tbody>
</table>

Both harnesses ran the same model, served by vLLM, on the same 212 cases
(75 scams, 137 legitimate). False alarms are legitimate cases flagged as risky. SafeGuard's F1 is
27.96 points higher (95% CI 21.5–34.2); on cases where the two disagree, SafeGuard is right 65 times
and Codex 5 times (exact McNemar p ≈ 2×10⁻¹⁴). See the [evaluation directory](backend/eval/).

## How one case travels through the system

To try the phone example, paste the seller's message into **Bằng chứng** (Evidence) and
your question into **Tin nhắn** (Message).

| Field | Example |
| --- | --- |
| Evidences | Chuyển cọc 500.000 đồng trong 10 phút để anh giữ máy nhé. Mai em qua xem máy. |
| Messages | Mình có nên chuyển khoản trước khi xem máy không? |

New evidence goes through the Extractor and then the Investigator. A question without case evidence can go straight
to the Investigator's chat assistant, as can a follow-up when the saved assessment is current.

### Extractor

[![The Extractor preprocesses evidence, explores links when enabled, verifies quotes, merges facts, and classifies scam patterns](docs/figures/extractor/extractor.svg)](docs/figures/extractor/extractor.pdf)

[Preprocessing](backend/phases/extractor/preprocess/) turns each input into text and source
references. The [Extractor](backend/phases/extractor/main.py) records the 500,000 VND deposit
separately from the price of the phone and keeps the quote that supports it.
It also records which phone numbers belong to the customer. For chats and call transcripts,
SafeGuard checks phone reputations after extraction so it can exclude the customer's own
contact details. A payment account needs a supporting label or transfer instruction.

If the buyer adds a QR code, `extract_session()` can send just the new evidence to the fact
extraction model and merge the result with the earlier facts. The
[scam classifier](backend/common/tools/scam_judge.py) reviews the entire case because the
deposit request and the payment instructions may appear in different messages.

#### PhishAgent

SafeGuard adapts the brand and domain checks from Cao et al.,
[PhishAgent: A Robust Multimodal Agent for Phishing Webpage Detection](https://arxiv.org/abs/2408.10738),
published at the 39th AAAI Conference on Artificial Intelligence
([**AAAI 2025**](https://ojs.aaai.org/index.php/AAAI/article/download/35003/37158#page=1)).

[![PhishAgent identifies the target brand, searches for the domain and brand separately, and checks for impersonation](docs/figures/common/tools/phish_agent/phish_agent.svg)](docs/figures/common/tools/phish_agent/phish_agent.pdf)

[PhishAgent](backend/common/tools/phish_agent/agent.py) is shared by the [Extractor](backend/phases/extractor/explore.py)
and the [Investigator](backend/phases/investigator/tools/links.py). They reuse completed brand checks for the same URL and configuration. If the buyer adds a listing URL and
web search is enabled, PhishAgent can identify the brand from the URL and page text. A local
index of legitimate brands, when available, supplies up to five candidates based on the
page text and an optional logo. If the text model cannot identify a brand, the vision model
examines the full screenshot.

PhishAgent searches separately for the domain and the brand. A domain match ends the check
without a flag. If the references mention the brand but the domain is missing, PhishAgent
flags possible impersonation. An inconclusive check can trigger one screenshot review and
a new search if the brand changes.

### Investigator

The Investigator adapts the iterative evidence gathering and verification process from Braun et al.,
[DEFAME: Dynamic Evidence-based FAct-checking with Multimodal Experts](https://proceedings.mlr.press/v267/braun25b.html),
published at the 42nd International Conference on Machine Learning
([**ICML 2025**](https://raw.githubusercontent.com/mlresearch/v267/main/assets/braun25b/braun25b.pdf)).

[![The Investigator chooses tools, evaluates their results, verifies supporting quotes, and returns a verdict](docs/figures/investigator/investigator.svg)](docs/figures/investigator/investigator.pdf)

The [Investigator](backend/phases/investigator/main.py) reads the masked evidence and any
available tool results. In one model call it can propose a verdict with quotes or select
one check that could change the answer. Each result goes back to the same decision step.
After six tool decisions by default, the model must give a verdict.

The [verifier](backend/phases/investigator/verifier.py) checks each quote against the
evidence or a tool result. Local rules also run at verification if the Investigator has
not requested them yet. A critical finding sets the verdict to **High risk**.

The four outcomes are **Low risk**, **Verification required**, **Suspicious**, and **High risk**.
The Investigator's chat assistant streams the answer
to the buyer's question, citing the evidence and explaining what remains uncertain.

#### Investigator tools

The Investigator selects one tool at a time when the result could change its verdict.
For example, it can check a deposit request against the inspection date without searching
the web. If the seller later sends a payment QR code, it can check the recipient separately.

| Tool | What it checks | When to use it |
| --- | --- | --- |
| [`check_transaction`](backend/phases/investigator/tools/risk_detection/) | Local rules for payments, channel history, scam signals and product photos | A payment request, seller claim or QR code needs context from the rest of the case. |
| [`parse_vietqr`](backend/phases/investigator/tools/vietqr.py) | Payment details encoded in a QR payload | The evidence contains a payment payload to compare with the seller's instructions. |
| [`check_bank_account`](backend/phases/investigator/tools/risk_detection/reputation.py) | Local reports and, when enabled, web reports about a recipient account | The evidence identifies an account as a payment destination. |
| [`lookup_threat_intel`](backend/phases/investigator/tools/risk_detection/reputation.py) | Local threat feeds for URLs, domains, phone numbers and accounts | An identifier in the case may match an existing report. |
| [`check_url_reputation`](backend/phases/investigator/tools/links.py) | Google Safe Browsing, URLhaus and VirusTotal | An observed URL needs a reputation check. |
| [`expand_short_link`](backend/phases/investigator/tools/links.py) | The destination of a shortened link | A short URL hides the destination. |
| [`check_official_domain`](backend/phases/investigator/tools/links.py) | A domain against the local list of official brand sites | A seller claims a link belongs to a known brand. |
| [`phish_agent`](backend/common/tools/phish_agent/) | Whether a page impersonates a brand | The brand behind a URL is unclear and the Extractor has no reusable result. |
| [`fetch_page`](backend/phases/investigator/tools/web.py) | Page content and signs of a credential form | The original URL alone does not explain what the page asks the user to do. |
| [`web_search`](backend/phases/investigator/tools/web.py) | Public sources about a claim, domain or brand | Independent sources could confirm or contradict a claim. |
| [`check_market_price`](backend/phases/investigator/tools/market.py) | The asking price against comparable offers | The case includes a product and price worth comparing. |
| [`find_place`](backend/phases/investigator/tools/places.py) | Business listings, addresses and reviews on Google Places | A seller claims to operate a shop or accommodation at a specific location. |

Online lookups require web search permission. The verifier uses local rule findings
even when the Investigator reaches a verdict without calling a tool.
The [assessment](backend/phases/investigator/assessment.py) links findings to their sources
so the [evidence map](frontend/features/report/evidence-map.tsx) can highlight the original words.

## Roles

| Role | Code | Method | Output |
| --- | --- | --- | --- |
| Extractor | [`extractor`](backend/phases/extractor/) | Parsers, OCR, language models, TypeSafe | Transaction facts, supporting quotes, and scam signals |
| Investigator | [`investigator`](backend/phases/investigator/) | LangGraph, [risk checks](backend/phases/investigator/tools/risk_detection/), optional lookups and quote verification | Case verdict, evidence highlights and cited reply |

## Data stores

By default, the backend keeps its runtime data in `backend/common/store/data/`.

| Store | Kind | Contents |
| --- | --- | --- |
| `sessions.sqlite` | SQLite | Conversations, attachments, fact versions, assessments, and shared API cache |
| `threat_intel.sqlite` | SQLite | Indicators from threat feeds and community reports |
| `agent_memory.sqlite` | SQLite | LangGraph checkpoints for investigations |
| `sessions_media/` | Files | Uploaded images referenced by case attachments |
| `settings.json` | JSON | Settings shared across the deployment |

Deleting a conversation can leave entries in the shared cache and investigation checkpoints.
The [database schema](docs/db-schema.md) documents the tables and deletion behavior in Vietnamese.

## API

Next.js forwards `/api/*` to FastAPI and attaches a Clerk session token. The table uses
backend paths. For example, the browser calls `/api/assistant/chat` for `POST /assistant/chat`.

| Route | Purpose |
| --- | --- |
| `GET /healthz` | Check the API and SQLite connection. |
| `GET /assistant/status` | Inspect model availability, permissions, and enabled tools. |
| `GET/POST /assistant/sessions` | List or create cases. |
| `GET/PATCH/DELETE /assistant/session/{session_id}` | Read, rename, or delete a case. |
| `POST /cases/{session_id}/evidence` | Add a file, URL, or text to a case. |
| `POST /extract`, `GET /extract/{session_id}` | Extract facts or read earlier versions. |
| `GET /assess/{session_id}` | Retrieve the current assessment or run a new one. |
| `GET /assess/{session_id}/stream` | Stream progress and the assessment as server-sent events. |
| `POST /assistant/chat` | Stream the assistant's reply and activity. |
| `POST /analyze`, `POST /scan/url`, `POST /scan/image` | Analyze an individual item outside the case workflow. |
| `GET /feeds/status`, `POST /feeds/update`, `POST /feeds/report` | Inspect feeds, refresh them, or report an indicator. |
| `GET/PATCH /settings` | Read or update shared settings. |

The standalone `/scan/url` route runs URL analyzers directly. To include PhishAgent, submit
the URL as case evidence with web search enabled and PhishAgent configured.

## Local development

Use Python 3.12 or newer, Node.js 24 or newer, and npm. FastAPI listens on port 8765 and
Next.js on port 3000. The commands below use a macOS or Linux shell.

```bash
git clone https://github.com/phucvo-nino-nvd/safeguard.git
cd safeguard
```

Start each step from the repository root.

**1. Environment**

```bash
cp backend/.env.example backend/.env
cp frontend/.env.local.example frontend/.env.local
```

Set `OPENROUTER_API_KEY` in `backend/.env` for the default models. Add `CLERK_SECRET_KEY`
to that file and set the same key in `frontend/.env.local`. Set
`NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY` in the frontend file using the same Clerk application.

Without the Clerk secret, the local backend accepts unauthenticated requests. Keep it on
loopback. Use fictional evidence for testing because cloud models and enabled tools can
receive text, images, audio, and URLs.

**2. Backend**

```bash
python3 -m venv backend/.venv
backend/.venv/bin/python -m pip install -r requirements.txt
cd backend
.venv/bin/python -m uvicorn api.router:app --reload --host 127.0.0.1 --port 8765
```

**3. Frontend**

In a second terminal, start the web app and open [localhost:3000](http://localhost:3000).

```bash
cd frontend
npm ci
npm run dev
```

**4. Tests**

```bash
(cd backend && CLERK_SECRET_KEY='' .venv/bin/python -m pytest -q)
(cd frontend && npm test && npm run typecheck)
```

The backend test command clears the Clerk secret for that process only. The
[evaluation directory](backend/eval/) contains example cases, a benchmark runner, and metrics.

### Optional integrations

Add provider keys to `backend/.env` and restart FastAPI. The
[configuration file](backend/common/config.yaml) sets the default models, tool permissions,
investigation limit, and retry count.

| Capability | Configuration |
| --- | --- |
| Screenshot OCR and text locations | `DATALAB_API_KEY` with cloud OCR enabled |
| Google Safe Browsing | `SAFE_BROWSING_API_KEY` |
| URLhaus | `URLHAUS_AUTH_KEY` |
| VirusTotal | `VIRUSTOTAL_API_KEY` |
| Reverse image search through Google Cloud Vision | `GOOGLE_VISION_API_KEY` |
| Business and address lookup through Google Places | `GOOGLE_PLACE_API_KEY` |
| PhishAgent page capture and search | `SEARXNG_URL` or `TAVILY_API_KEY`, web search enabled, Playwright, and Chromium |

To enable PhishAgent page capture, run these commands from the repository root.

```bash
backend/.venv/bin/python -m pip install playwright
backend/.venv/bin/python -m playwright install chromium
```

For offline retrieval, install the CLIP dependencies listed in [requirements.txt](requirements.txt).
Download the [precomputed brand index from Hugging Face](https://huggingface.co/datasets/ninovo/safeguard)
to skip embedding the reference catalog, or [build your own catalog](backend/common/tools/phish_agent/build_bkb.py).
Logo detection also needs Detectron2, its configuration, and model weights.
[PhishAgentConfig](backend/common/config.py) defines their paths.

## Deployment

[Railway](railway.json) starts the API with [`backend/start.sh`](backend/start.sh) and checks
`/healthz`. Set `CLERK_SECRET_KEY` on the backend and mount persistent storage at
`backend/common/store/data/` to retain cases across deployments.

Deploy the frontend as a Next.js app with `API_PROXY_TARGET` set to the backend origin.
Set `DEMO_LOCK_GLOBAL_SETTINGS=true` on the backend to disable changes to shared settings
and manual feed refreshes on a public demo.

## Tech stack

The [optional integrations](#optional-integrations) section lists the keys and setup steps
for external checks. Each URL reputation service can be enabled independently.

| Layer | Technology |
| --- | --- |
| Frontend | Next.js 15 App Router, React 18, TypeScript, Clerk |
| Backend | Python, FastAPI, Uvicorn, Pydantic |
| Investigation and scam classification | LangGraph, LangChain, TypeSafe |
| Model providers | OpenRouter, OpenAI, self-hosted vLLM |
| Screenshots, QR codes and reverse image search | OpenCV, Datalab OCR, Google Cloud Vision Web Detection |
| Web search and page capture | DuckDuckGo, SearXNG, Tavily, Jina Reader, Beautiful Soup, Playwright, Chromium |
| Brand retrieval and logo detection | CLIP, PyTorch, Hugging Face Transformers, Detectron2 |
| URL reputation | Google Safe Browsing, URLhaus, VirusTotal |
| Domain and certificate checks | DNS, RDAP, TLS, Certificate Transparency via crt.sh |
| Default threat feeds | OpenPhish, Phishing.Database, Phishunt, Chống Lừa Đảo |
| Domain popularity | Tranco |
| Address and business verification | OpenStreetMap Nominatim, Google Places API |
| Storage | SQLite, local media files |

## Repository layout

```text
.
├── backend/
│   ├── api/                           # FastAPI entry point, authentication, feeds
│   ├── phases/
│   │   ├── extractor/                 # Preprocessing, web exploration, fact extraction
│   │   └── investigator/              # Investigation graph, tools, chat
│   │       └── tools/risk_detection/  # Evidence and transaction checks
│   ├── common/                        # Configuration, shared tools, schemas, storage
│   │   └── tools/phish_agent/         # Shared brand and domain checks
│   ├── eval/                          # Benchmark cases and metrics
│   └── tests/                         # Backend tests
├── frontend/
│   ├── app/                           # Pages and layouts
│   ├── features/                      # Composer, conversation, activity, evidence map
│   ├── shared/api/                    # API client and event streams
│   └── middleware.ts                  # Clerk session handling
├── docs/
│   ├── figures/                       # Workflow diagrams and TikZ sources
│   └── db-schema.md                   # SQLite schema
├── railway.json                       # Backend deployment
└── requirements.txt                   # Python dependencies
```

## License

SafeGuard is licensed under the [Apache License 2.0](LICENSE). The web app uses
[Fluent UI System Icons](frontend/LICENSE.fluentui-system-icons) under their own license.
