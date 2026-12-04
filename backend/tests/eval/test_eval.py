from __future__ import annotations

from eval import metrics as M


def test_confusion_and_prf():
    tp, fp, tn, fn = M.confusion_counts([1, 1, 0, 0], [1, 0, 0, 1])
    assert (tp, fp, tn, fn) == (1, 1, 1, 1)
    prf = M.precision_recall_f1(tp, fp, tn, fn)
    assert prf["precision"] == 0.5 and prf["recall"] == 0.5 and prf["f1"] == 0.5


def test_roc_auc_perfect_and_random():
    assert M.roc_auc([0, 0, 1, 1], [0.1, 0.2, 0.8, 0.9]) == 1.0
    assert M.roc_auc([0, 1, 0, 1], [0.5, 0.5, 0.5, 0.5]) == 0.5
