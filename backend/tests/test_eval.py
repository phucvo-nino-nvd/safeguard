"""Evaluation harness tests: metrics correctness + a small synthetic benchmark run."""

from __future__ import annotations

import tempfile
from pathlib import Path

from backend.eval import metrics as M
from backend.eval.benchmark import run
from backend.eval.synth import synthesize


def test_confusion_and_prf():
    y_true = [1, 1, 0, 0]
    y_pred = [1, 0, 0, 1]
    tp, fp, tn, fn = M.confusion_counts(y_true, y_pred)
    assert (tp, fp, tn, fn) == (1, 1, 1, 1)
    prf = M.precision_recall_f1(tp, fp, tn, fn)
    assert prf["precision"] == 0.5 and prf["recall"] == 0.5 and prf["f1"] == 0.5


def test_roc_auc_perfect_and_random():
    assert M.roc_auc([0, 0, 1, 1], [0.1, 0.2, 0.8, 0.9]) == 1.0
    assert M.roc_auc([0, 1, 0, 1], [0.5, 0.5, 0.5, 0.5]) == 0.5  # all ties -> 0.5


def test_svg_charts_are_svg():
    assert M.svg_roc([(0, 0), (0, 1), (1, 1)], 0.95).startswith("<svg")
    assert "<svg" in M.svg_confusion(5, 1, 4, 2)
    assert "<svg" in M.svg_bars([("url", 12.0), ("header", 8.0)])


def test_synth_and_benchmark_end_to_end():
    with tempfile.TemporaryDirectory() as d:
        corpus = Path(d) / "corpus"
        labels = synthesize(corpus, n_each=8, seed=1)
        report = run(labels, out_dir=Path(d) / "out")
        assert report["n_samples"] == 16
        assert 0.0 <= report["roc_auc"] <= 1.0
        assert set(report["confusion"]) == {"tp", "fp", "tn", "fn"}
        assert (Path(d) / "out" / "roc.svg").is_file()
        assert (Path(d) / "out" / "metrics.json").is_file()
