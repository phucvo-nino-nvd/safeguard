"""Classification metrics + brand-styled SVG charts, both dependency-free.

Metrics (precision/recall/F1, ROC-AUC, confusion) are computed in pure Python so the
benchmark runs on the base install. Charts are emitted as self-contained SVG in the pelud1n
palette, so the README has visuals whether or not matplotlib is installed.
"""

from __future__ import annotations

from typing import Sequence

INK = "#0A0A0B"
INK_850 = "#141416"
INK_700 = "#2D2D32"
BONE = "#ECE7DB"
BONE_300 = "#8F897B"
BLOOD = "#B5202C"
BLOOD_BRIGHT = "#D8333F"
TOXIC = "#7E8A55"
MUSTARD = "#C49A3C"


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
    """AUC via the Mann-Whitney U statistic (rank-based; handles ties)."""
    pairs = sorted(zip(y_score, y_true), key=lambda z: z[0])
    ranks = [0.0] * len(pairs)
    i = 0
    while i < len(pairs):
        j = i
        while j < len(pairs) and pairs[j][0] == pairs[i][0]:
            j += 1
        avg_rank = (i + j - 1) / 2.0 + 1.0  # 1-based average rank for the tie group
        for k in range(i, j):
            ranks[k] = avg_rank
        i = j
    n_pos = sum(1 for _, t in pairs if t == 1)
    n_neg = len(pairs) - n_pos
    if n_pos == 0 or n_neg == 0:
        return 0.5
    sum_ranks_pos = sum(r for r, (_, t) in zip(ranks, pairs) if t == 1)
    u = sum_ranks_pos - n_pos * (n_pos + 1) / 2.0
    return u / (n_pos * n_neg)


def roc_curve(y_true: Sequence[int], y_score: Sequence[float]) -> list[tuple[float, float]]:
    """Return (fpr, tpr) points sweeping the threshold from high to low."""
    order = sorted(range(len(y_score)), key=lambda i: y_score[i], reverse=True)
    p = sum(1 for t in y_true if t == 1) or 1
    n = sum(1 for t in y_true if t == 0) or 1
    tp = fp = 0
    points = [(0.0, 0.0)]
    for i in order:
        if y_true[i] == 1:
            tp += 1
        else:
            fp += 1
        points.append((fp / n, tp / p))
    return points


# --------------------------------------------------------------------------- #
# SVG charts (self-contained, brand palette)
# --------------------------------------------------------------------------- #
def svg_roc(points: list[tuple[float, float]], auc: float, size: int = 300) -> str:
    pad = 34
    inner = size - 2 * pad

    def xy(fpr: float, tpr: float) -> tuple[float, float]:
        return pad + fpr * inner, size - pad - tpr * inner

    path = " ".join(
        ("M" if i == 0 else "L") + f"{x:.1f},{y:.1f}"
        for i, (fpr, tpr) in enumerate(points)
        for x, y in [xy(fpr, tpr)]
    )
    diag = f"M{pad},{size-pad} L{size-pad},{pad}"
    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {size} {size}" width="{size}" height="{size}" font-family="monospace">
<rect width="{size}" height="{size}" fill="{INK}"/>
<rect x="{pad}" y="{pad}" width="{inner}" height="{inner}" fill="{INK_850}" stroke="{INK_700}"/>
<path d="{diag}" stroke="{BONE_300}" stroke-dasharray="3 3" fill="none" opacity="0.5"/>
<path d="{path}" stroke="{BLOOD_BRIGHT}" stroke-width="2" fill="none"/>
<text x="{pad}" y="{pad-12}" fill="{BONE}" font-size="11" letter-spacing="2">ROC</text>
<text x="{size-pad}" y="{pad-12}" fill="{BLOOD_BRIGHT}" font-size="12" text-anchor="end">AUC {auc:.3f}</text>
<text x="{size/2}" y="{size-8}" fill="{BONE_300}" font-size="9" text-anchor="middle">false positive rate</text>
<text x="12" y="{size/2}" fill="{BONE_300}" font-size="9" text-anchor="middle" transform="rotate(-90 12 {size/2})">true positive rate</text>
</svg>"""


def svg_confusion(tp: int, fp: int, tn: int, fn: int, size: int = 300) -> str:
    pad, cell = 46, 92
    cells = [
        (0, 0, "TN", tn, TOXIC), (1, 0, "FP", fp, MUSTARD),
        (0, 1, "FN", fn, MUSTARD), (1, 1, "TP", tp, BLOOD_BRIGHT),
    ]
    rects = []
    total = max(1, tp + fp + tn + fn)
    for cx, cy, lbl, val, col in cells:
        x, y = pad + cx * cell, pad + cy * cell
        op = 0.15 + 0.75 * (val / total)
        rects.append(
            f'<rect x="{x}" y="{y}" width="{cell-4}" height="{cell-4}" fill="{col}" opacity="{op:.2f}" stroke="{INK_700}"/>'
            f'<text x="{x+(cell-4)/2}" y="{y+(cell-4)/2-4}" fill="{BONE}" font-size="20" text-anchor="middle">{val}</text>'
            f'<text x="{x+(cell-4)/2}" y="{y+(cell-4)/2+14}" fill="{BONE_300}" font-size="10" text-anchor="middle">{lbl}</text>'
        )
    w = pad * 2 + cell * 2
    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {w}" width="{w}" height="{w}" font-family="monospace">
<rect width="{w}" height="{w}" fill="{INK}"/>
<text x="{pad}" y="26" fill="{BONE}" font-size="11" letter-spacing="2">CONFUSION MATRIX</text>
<text x="{pad+cell/2}" y="{pad-6}" fill="{BONE_300}" font-size="9" text-anchor="middle">pred benign</text>
<text x="{pad+cell+cell/2}" y="{pad-6}" fill="{BONE_300}" font-size="9" text-anchor="middle">pred phish</text>
<text x="18" y="{pad+cell/2}" fill="{BONE_300}" font-size="9" text-anchor="middle" transform="rotate(-90 18 {pad+cell/2})">true benign</text>
<text x="18" y="{pad+cell+cell/2}" fill="{BONE_300}" font-size="9" text-anchor="middle" transform="rotate(-90 18 {pad+cell+cell/2})">true phish</text>
{''.join(rects)}
</svg>"""


def svg_bars(items: list[tuple[str, float]], title: str = "SIGNAL ABLATION (AUC drop)", width: int = 380) -> str:
    row_h, pad_top, pad_left = 26, 40, 130
    height = pad_top + row_h * len(items) + 16
    maxv = max((abs(v) for _, v in items), default=1.0) or 1.0
    bar_area = width - pad_left - 62  # reserve room so value labels never clip
    rows = []
    for i, (name, val) in enumerate(items):
        y = pad_top + i * row_h
        w = abs(val) / maxv * bar_area
        rows.append(
            f'<text x="{pad_left-8}" y="{y+13}" fill="{BONE_300}" font-size="10" text-anchor="end">{name}</text>'
            f'<rect x="{pad_left}" y="{y+3}" width="{w:.1f}" height="14" fill="{BLOOD}"/>'
            f'<text x="{pad_left+w+5}" y="{y+13}" fill="{BONE}" font-size="10">{val:+.3f}</text>'
        )
    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="{width}" height="{height}" font-family="monospace">
<rect width="{width}" height="{height}" fill="{INK}"/>
<text x="20" y="24" fill="{BONE}" font-size="11" letter-spacing="2">{title}</text>
{''.join(rows)}
</svg>"""
