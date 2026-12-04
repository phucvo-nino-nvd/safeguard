from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path
from typing import Optional

from common.config import load_config
from common.schema import Category
from roles.extractor.parser import parse_file
from eval import metrics as M
from roles.guardrail.main import MODEL_PATH, RiskEngine, analyze_artifact, feature_vector


def load_labels(labels_csv: str | Path) -> list[tuple[Path, int]]:
    labels_csv = Path(labels_csv)
    base = labels_csv.parent
    out: list[tuple[Path, int]] = []
    with open(labels_csv, newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            p = Path(row["path"])
            if not p.is_absolute():
                p = base / p
            out.append((p, int(row["label"])))
    return out


def run(
    labels_csv: str | Path,
    out_dir: str | Path = "docs/img",
    threshold: Optional[float] = None,
    train_ml: bool = False,
) -> dict:
    config = load_config()
    engine = RiskEngine(config)
    threshold = threshold if threshold is not None else config.scoring.suspicious_threshold
    samples = load_labels(labels_csv)
    if not samples:
        raise SystemExit("no labeled samples found")

    y_true: list[int] = []
    y_score: list[float] = []
    findings_by_sample: list[list] = []
    feats_rows: list[dict] = []
    contrib_sums: dict[str, float] = {}
    n_phish = 0
    n_err = 0

    for path, label in samples:
        try:
            artifact = parse_file(path)
            result = analyze_artifact(artifact, config)
        except Exception:  # noqa: BLE001
            n_err += 1
            continue
        y_true.append(label)
        y_score.append(result.score)
        findings_by_sample.append(list(result.findings))
        feats_rows.append({**feature_vector(result.findings, config), "_label": label})
        if label == 1:
            n_phish += 1
            for c in result.contributions:
                contrib_sums[c.signal] = contrib_sums.get(c.signal, 0.0) + c.contribution

    y_pred = [1 if s >= threshold else 0 for s in y_score]
    tp, fp, tn, fn = M.confusion_counts(y_true, y_pred)
    prf = M.precision_recall_f1(tp, fp, tn, fn)
    auc = M.roc_auc(y_true, y_score)
    roc = M.roc_curve(y_true, y_score)

    ablation: dict[str, float] = {}
    for cat in [c.value for c in Category if c != Category.OTHER]:
        ablated_scores = []
        for findings in findings_by_sample:
            kept = [f for f in findings
                    if (f.category if isinstance(f.category, str) else f.category.value) != cat]
            ablated_scores.append(engine.score(kept).score)
        ablation[cat] = round(auc - M.roc_auc(y_true, ablated_scores), 4)

    ml = _maybe_train_ml(feats_rows) if train_ml else None

    mean_contrib = {k: round(v / max(1, n_phish), 2) for k, v in contrib_sums.items()}
    contrib_items = sorted(mean_contrib.items(), key=lambda kv: kv[1], reverse=True)

    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "roc.svg").write_text(M.svg_roc(roc, auc), encoding="utf-8")
    (out_dir / "confusion.svg").write_text(M.svg_confusion(tp, fp, tn, fn), encoding="utf-8")
    (out_dir / "contribution.svg").write_text(
        M.svg_bars(contrib_items, title="MEAN SIGNAL CONTRIBUTION · phishing mail"), encoding="utf-8")
    _maybe_matplotlib(roc, auc, out_dir)

    report = {
        "n_samples": len(y_true),
        "n_errors": n_err,
        "threshold": threshold,
        "confusion": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "metrics": {k: round(v, 4) for k, v in prf.items()},
        "roc_auc": round(auc, 4),
        "mean_contribution_phishing": mean_contrib,
        "ablation_auc_drop": ablation,
        "ml": ml,
    }
    (out_dir / "metrics.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    (out_dir / "metrics.md").write_text(_markdown(report), encoding="utf-8")
    return report


def _markdown(rep: dict) -> str:
    m, c = rep["metrics"], rep["confusion"]
    lines = [
        "| metric | value |", "| --- | --- |",
        f"| samples | {rep['n_samples']} |",
        f"| ROC-AUC | **{rep['roc_auc']:.3f}** |",
        f"| precision | {m['precision']:.3f} |",
        f"| recall | {m['recall']:.3f} |",
        f"| F1 | {m['f1']:.3f} |",
        f"| accuracy | {m['accuracy']:.3f} |",
        f"| confusion (TP/FP/TN/FN) | {c['tp']} / {c['fp']} / {c['tn']} / {c['fn']} |",
    ]
    if rep.get("ml"):
        lines.append(f"| ML model AUC (cv) | {rep['ml'].get('cv_auc','—')} |")
    return "\n".join(lines) + "\n"


def _maybe_train_ml(feats_rows: list[dict]) -> Optional[dict]:
    try:
        import joblib  # type: ignore
        import numpy as np  # type: ignore
        from sklearn.linear_model import LogisticRegression  # type: ignore
        from sklearn.model_selection import cross_val_score  # type: ignore
    except ImportError:
        return {"status": "skipped: scikit-learn not installed"}

    if not feats_rows:
        return {"status": "skipped: no successfully parsed samples"}
    feat_names = sorted(k for k in feats_rows[0] if k != "_label")
    X = np.array([[r[n] for n in feat_names] for r in feats_rows])
    y = np.array([r["_label"] for r in feats_rows])
    if len(set(y.tolist())) < 2 or len(y) < 10:
        return {"status": "skipped: too few / single-class samples"}
    model = LogisticRegression(max_iter=1000)
    folds = min(5, int(min(sum(y), len(y) - sum(y))))
    cv_auc = float(cross_val_score(model, X, y, cv=max(2, folds), scoring="roc_auc").mean())
    model.fit(X, y)
    MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump({"model": model, "features": feat_names}, MODEL_PATH)
    return {"status": "ok", "cv_auc": round(cv_auc, 4), "features": feat_names}


def _maybe_matplotlib(roc, auc, out_dir: Path) -> None:
    try:
        import matplotlib  # type: ignore
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt  # type: ignore
    except ImportError:
        return
    fig, ax = plt.subplots(figsize=(4, 4))
    ax.plot([p[0] for p in roc], [p[1] for p in roc], color="#D8333F")
    ax.plot([0, 1], [0, 1], "--", color="#8F897B")
    ax.set_title(f"ROC (AUC={auc:.3f})"); ax.set_xlabel("FPR"); ax.set_ylabel("TPR")
    fig.savefig(out_dir / "roc.png", dpi=120, bbox_inches="tight")
    plt.close(fig)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Scop3 evaluation harness")
    p.add_argument("--labels", help="labels.csv (columns: path,label)")
    p.add_argument("--synthesize", action="store_true", help="generate + evaluate a seeded synthetic demo set")
    p.add_argument("--n", type=int, default=25, help="samples per class when synthesizing")
    p.add_argument("--out", default="docs/img", help="output dir for charts + metrics")
    p.add_argument("--threshold", type=float, default=None)
    p.add_argument("--train-ml", action="store_true", help="also train an optional ML classifier")
    args = p.parse_args(argv)

    if args.synthesize:
        from eval.synth import synthesize
        labels = synthesize("eval/datasets/synthetic", n_each=args.n)
    elif args.labels:
        labels = args.labels
    else:
        p.error("provide --synthesize or --labels")

    report = run(labels, out_dir=args.out, threshold=args.threshold, train_ml=args.train_ml)
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
