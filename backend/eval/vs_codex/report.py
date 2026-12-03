import json
import random
import sys
from pathlib import Path

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE.parent.parent))

from common.config import load_config  # noqa: E402
from eval import metrics as M  # noqa: E402

FLAGGED = {"HIGH_RISK", "SUSPICIOUS"}


def verdict(r: dict, thr: float) -> str:
    if not r["system"].startswith("safeguard"):
        return r["verdict"]
    if any(sev == "critical" for _, sev in r.get("findings", [])) or r["score"] >= 60:
        return "HIGH_RISK"
    if r["score"] >= thr:
        return "SUSPICIOUS"
    return "LOW_RISK" if r["verdict"] == "LOW_RISK" else "VERIFICATION_REQUIRED"


def auc_ci(y: list[int], s: list[float], n: int = 2000) -> tuple[float, float]:
    rng, pos, neg, aucs = random.Random(7), [i for i, v in enumerate(y) if v], [i for i, v in enumerate(y) if not v], []
    for _ in range(n):
        idx = [rng.choice(pos) for _ in pos] + [rng.choice(neg) for _ in neg]
        aucs.append(M.roc_auc([y[i] for i in idx], [s[i] for i in idx]))
    aucs.sort()
    return aucs[int(0.025 * n)], aucs[int(0.975 * n)]


def main(split: str = "test") -> None:
    thr = load_config().scoring.suspicious_threshold
    cases = {json.loads(l)["id"]: json.loads(l) for l in (HERE / "cases.jsonl").read_text(encoding="utf-8").splitlines()}
    rows = [json.loads(l) for l in (HERE / "results.jsonl").read_text(encoding="utf-8").splitlines()]
    rows = [r for r in rows if r.get("verdict") and not r.get("error")
            and (split == "all" or cases[r["id"]].get("split") == split)]
    print(f"split={split}  SafeGuard suspicious threshold={thr}\n")
    print(f"{'system':16} {'scam':>4} {'legit':>5} {'AUC':>5} {'95% CI':>13} {'recall':>7} {'FPR':>5} {'FPR hard':>8} {'precision':>9} {'F1':>5}")
    for system in sorted({r["system"] for r in rows}):
        rs = [r for r in rows if r["system"] == system]
        y = [int(cases[r["id"]]["label"] == "scam") for r in rs]
        s = [float(r["score"]) for r in rs]
        p = [int(verdict(r, thr) in FLAGGED) for r in rs]
        if not (any(y) and not all(y)):
            print(f"{system:16} needs both scam and legit results")
            continue
        auc = M.roc_auc(y, s)
        lo, hi = auc_ci(y, s)
        tp, fp, tn, fn = M.confusion_counts(y, p)
        prf = M.precision_recall_f1(tp, fp, tn, fn)
        hard = [pi for r, yi, pi in zip(rs, y, p) if not yi and cases[r["id"]].get("hard")]
        print(f"{system:16} {sum(y):4} {len(y) - sum(y):5} {auc:5.2f} {f'[{lo:.2f}, {hi:.2f}]':>13} {prf['recall']:7.0%} "
              f"{fp / (fp + tn):5.0%} {sum(hard) / len(hard) if hard else 0:8.0%} {prf['precision']:9.0%} {prf['f1']:5.2f}")
        (HERE / f"roc_{system}_{split}.svg").write_text(M.svg_roc(M.roc_curve(y, s), auc), encoding="utf-8")


if __name__ == "__main__":
    main(*(sys.argv[1:2] or ["test"]))
