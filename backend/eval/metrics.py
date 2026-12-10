from __future__ import annotations

import json
import random
import sys
from pathlib import Path
from typing import Sequence

HERE = Path(__file__).parent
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
