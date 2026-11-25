# Datasets

**Nothing in this folder is committed** (`eval/datasets/*` is git‑ignored except this file).
Bring your own corpora and **verify each one's license and current availability** before use.

## Layout expected by the harness

```
eval/datasets/
├── labels.csv          # columns: path,label   (label: 0 = benign, 1 = phishing)
└── *.eml               # the messages referenced by labels.csv (relative paths ok)
```

Run:

```bash
python -m backend.eval.benchmark --labels eval/datasets/labels.csv
# or generate a seeded synthetic demo set:
python -m backend.eval.benchmark --synthesize
```

## Suggested public corpora

| Purpose | Corpus | Notes |
| --- | --- | --- |
| Phishing | **Nazario Phishing Corpus** | Long‑running research collection of phishing emails. |
| Phishing URLs | **PhishTank** | Community‑verified phishing URLs (API/feed). |
| Spam | **SpamAssassin public corpus** | Classic labeled spam. |
| Ham (legit) | **SpamAssassin ham**, **Enron email dataset** | Legitimate mail for the negative class. |
| Human vs AI | **HC3 (Human ChatGPT Comparison Corpus)** | Calibrate the authorship signal on *generic* human‑vs‑AI text — **not** by generating phishing. |
| Impersonated brands | curated lookalike list | See `brands:` in `config.yaml`. |

Licenses vary (research‑only, CC, etc.) and availability changes over time — check before
downloading or redistributing. Keep any PII out of version control.
