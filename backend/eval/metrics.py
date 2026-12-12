from __future__ import annotations

import json
import random
import statistics
import sys
from collections import Counter
from pathlib import Path
from typing import Sequence

HERE = Path(__file__).parent
SYSTEMS = ("codex", "safeguard")
FLAGGED = {"HIGH_RISK", "SUSPICIOUS"}
RANK = {"LOW_RISK": 0, "VERIFICATION_REQUIRED": 1, "SUSPICIOUS": 2, "HIGH_RISK": 3}


def confusion_counts(y_true: Sequence[int], y_pred: Sequence[int]) -> tuple[int, int, int, int]:
    tp = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 1)
    fp = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 1)
    tn = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 0)
    fn = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 0)
    return tp, fp, tn, fn


def precision_recall_f1(tp: int, fp: int, tn: int, fn: int) -> dict[str, float]:
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    accuracy = (tp + tn) / (tp + fp + tn + fn) if (tp + fp + tn + fn) else 0.0
    return {"precision": precision, "recall": recall, "f1": f1, "accuracy": accuracy}


def roc_auc(y_true: Sequence[int], y_score: Sequence[float]) -> float:
    pairs = sorted(zip(y_score, y_true), key=lambda z: z[0])
    ranks = [0.0] * len(pairs)
    i = 0
    while i < len(pairs):
        j = i
        while j < len(pairs) and pairs[j][0] == pairs[i][0]:
            j += 1
        for k in range(i, j):
            ranks[k] = (i + j - 1) / 2.0 + 1.0
        i = j
    n_pos = sum(1 for _, t in pairs if t == 1)
    n_neg = len(pairs) - n_pos
    if n_pos == 0 or n_neg == 0:
        return 0.5
    u = sum(r for r, (_, t) in zip(ranks, pairs) if t == 1) - n_pos * (n_pos + 1) / 2.0
    return u / (n_pos * n_neg)


def auc_ci(y: list[int], s: list[float], n: int = 2000) -> tuple[float, float]:
    rng = random.Random(7)
    pos = [i for i, v in enumerate(y) if v]
    neg = [i for i, v in enumerate(y) if not v]
    aucs = []
    for _ in range(n):
        idx = [rng.choice(pos) for _ in pos] + [rng.choice(neg) for _ in neg]
        aucs.append(roc_auc([y[i] for i in idx], [s[i] for i in idx]))
    aucs.sort()
    return aucs[int(0.025 * n)], aucs[int(0.975 * n)]


def f1_interval(y, flags):
    """Resample the same labeled examples for both systems, preserving class counts."""
    rng = random.Random(7)
    groups = [[], []]
    for label, sg, codex in zip(y, flags["safeguard"], flags["codex"]):
        groups[label].append((sg, codex))
    deltas = []
    for _ in range(2000):
        neg, pos = (Counter(rng.choices(g, k=len(g))) for g in groups)
        scores = []
        for i in (0, 1):
            tp = sum(n for p, n in pos.items() if p[i])
            fp = sum(n for p, n in neg.items() if p[i])
            scores.append(2 * tp / (len(groups[1]) + tp + fp))
        deltas.append(scores[0] - scores[1])
    deltas.sort()
    return [deltas[50], deltas[1950]]


def paired_report(cases, results):
    paired = [c for c in cases if all(results.get((s, c["id"]), {}).get("verdict") in RANK for s in SYSTEMS)]
    report = {"total": len(cases), "paired": len(paired), "positive": sum(c["y"] for c in paired)}
    y = [c["y"] for c in paired]
    correct = {}
    predictions = {}
    for system in SYSTEMS:
        rows = [results[system, c["id"]] for c in paired]
        verdicts = [r["verdict"] for r in rows]
        flags = [v in FLAGGED for v in verdicts]
        predictions[system] = flags
        correct[system] = {c["id"] for c, flag in zip(paired, flags) if flag == c["y"]}
        tp, fp, tn, fn = confusion_counts(y, flags)
        scores = {}
        if len(set(y)) == 2:
            scores = precision_recall_f1(tp, fp, tn, fn)
            scores.update(fpr=fp / (fp + tn), auc=roc_auc(y, [RANK[v] for v in verdicts]))
        report[system] = {
            "errors": sum(bool(results.get((system, c["id"]), {}).get("error")) for c in cases),
            "review": verdicts.count("VERIFICATION_REQUIRED"),
            "tp": tp, "fp": fp, "tn": tn, "fn": fn, **scores,
            "median_seconds": statistics.median(r["seconds"] for r in rows) if rows else None,
        }
    for system, other in (SYSTEMS, SYSTEMS[::-1]):
        report[system]["only_correct"] = len(correct[system] - correct[other])
    if len(set(y)) == 2:
        report["f1_delta"] = report["safeguard"]["f1"] - report["codex"]["f1"]
        report["f1_delta_ci95"] = f1_interval(y, predictions)
    return report


def main(split: str = "test") -> None:
    cases = {c["id"]: c for c in map(json.loads, (HERE / "cases.jsonl").read_text(encoding="utf-8").splitlines())}
    rows = [json.loads(l) for l in (HERE / "results.jsonl").read_text(encoding="utf-8").splitlines()]
    rows = [r for r in rows if r.get("verdict") and not r.get("error")
            and (split == "all" or cases[r["id"]].get("split") == split)]
    print(f"split={split}\n")
    print(f"{'system':16} {'scam':>4} {'legit':>5} {'AUC':>5} {'95% CI':>13} {'recall':>7} {'FPR':>5} {'FPR hard':>8} {'precision':>9} {'F1':>5}")
    for system in sorted({r["system"] for r in rows}):
        rs = [r for r in rows if r["system"] == system]
        y = [int(cases[r["id"]]["label"] == "scam") for r in rs]
        s = [RANK[r["verdict"]] for r in rs]
        p = [int(r["verdict"] in FLAGGED) for r in rs]
        if not (any(y) and not all(y)):
            print(f"{system:16} needs both scam and legit results")
            continue
        auc = roc_auc(y, s)
        lo, hi = auc_ci(y, s)
        tp, fp, tn, fn = confusion_counts(y, p)
        prf = precision_recall_f1(tp, fp, tn, fn)
        hard = [pi for r, yi, pi in zip(rs, y, p) if not yi and cases[r["id"]].get("hard")]
        print(f"{system:16} {sum(y):4} {len(y) - sum(y):5} {auc:5.2f} {f'[{lo:.2f}, {hi:.2f}]':>13} {prf['recall']:7.0%} "
              f"{fp / (fp + tn):5.0%} {sum(hard) / len(hard) if hard else 0:8.0%} {prf['precision']:9.0%} {prf['f1']:5.2f}")


if __name__ == "__main__":
    main(*(sys.argv[1:2] or ["test"]))
