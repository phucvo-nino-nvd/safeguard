"""Compare OCR engines on your own screenshots, through the same code path the app uses.

Put images in a folder, each with a hand-typed ground truth next to it (``zalo1.png`` + ``zalo1.txt``),
then from backend/:

    .venv/bin/python -m eval.ocr_compare eval/datasets/ocr
    .venv/bin/python -m eval.ocr_compare eval/datasets/ocr --engines tesseract,datalab

Metrics per engine (lower CER is better):
  cer        character error rate vs the truth (whitespace collapsed, case kept)
  cer_noacc  the same with Vietnamese accents stripped — the gap to ``cer`` is accent mistakes
  numbers    share of the truth's 3+ digit runs (amounts, account/phone numbers) read exactly
  sec        mean OCR time per image

``datalab`` uploads the images to Datalab, so it only runs when you list it AND DATALAB_API_KEY is set.
"""

from __future__ import annotations

import argparse
import json
import re
import time
import unicodedata
from pathlib import Path

from core.config import load_config
from core.textutils import levenshtein
from intake import main as intake

IMAGE_EXT = {".png", ".jpg", ".jpeg", ".webp", ".bmp"}


def norm(s: str) -> str:
    return " ".join(unicodedata.normalize("NFC", s).split())


def strip_accents(s: str) -> str:
    s = unicodedata.normalize("NFD", s).replace("đ", "d").replace("Đ", "D")
    return "".join(c for c in s if unicodedata.category(c) != "Mn")


def cer(hyp: str, ref: str) -> float:
    if not ref:
        return 0.0 if not hyp else 1.0
    return levenshtein(hyp, ref) / len(ref)


def numbers_hit(hyp: str, ref: str) -> float | None:
    want = re.findall(r"\d{3,}", ref.replace(".", "").replace(",", ""))
    if not want:
        return None
    got = set(re.findall(r"\d{3,}", hyp.replace(".", "").replace(",", "")))
    return sum(w in got for w in want) / len(want)


def run_engine(engine: str, data: bytes, cfg) -> tuple[str | None, float]:
    cfg.ocr.engine_order = [engine]
    t = time.perf_counter()
    image, theme = intake._preprocess(data, cfg) if cfg.ocr.preprocess else (data, "unknown")
    res = intake._run_ocr(image, cfg, theme, data)
    return (res.text if res.engine else None), time.perf_counter() - t


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("folder", type=Path)
    ap.add_argument("--engines", default="tesseract", help="comma list: tesseract,easyocr,datalab")
    ap.add_argument("--out", type=Path, help="write per-image results as JSON")
    args = ap.parse_args()

    cfg = load_config()
    engines = [e.strip() for e in args.engines.split(",") if e.strip()]
    if "datalab" in engines:  # listing it on the command line is the opt-in
        cfg.assistant.allow_network = cfg.assistant.allow_cloud_ocr = True

    pairs = [(p, p.with_suffix(".txt")) for p in sorted(args.folder.iterdir())
             if p.suffix.lower() in IMAGE_EXT and p.with_suffix(".txt").is_file()]
    if not pairs:
        raise SystemExit(f"no image + .txt pairs in {args.folder}")

    rows: list[dict] = []
    for img, txt in pairs:
        ref, data = norm(txt.read_text(encoding="utf-8")), img.read_bytes()
        for engine in engines:
            text, sec = run_engine(engine, data, cfg)
            row = {"image": img.name, "engine": engine, "sec": round(sec, 2), "ok": text is not None}
            if text is not None:
                hyp = norm(text)
                row |= {"cer": cer(hyp, ref), "cer_noacc": cer(strip_accents(hyp), strip_accents(ref)),
                        "numbers": numbers_hit(hyp, ref), "text": hyp}
            rows.append(row)
            print(f"  {img.name:<28} {engine:<10} " + (f"cer {row['cer']:.3f}" if text is not None else "unavailable"))

    print(f"\n{len(pairs)} images\n")
    print("| engine | ran | cer | cer_noacc | accent gap | numbers | sec/img |")
    print("|---|---|---|---|---|---|---|")
    for engine in engines:
        r = [x for x in rows if x["engine"] == engine]
        ok = [x for x in r if x["ok"]]
        if not ok:
            print(f"| {engine} | 0/{len(r)} | — | — | — | — | — |")
            continue
        avg = lambda k: sum(x[k] for x in ok) / len(ok)  # noqa: E731
        nums = [x["numbers"] for x in ok if x["numbers"] is not None]
        print(f"| {engine} | {len(ok)}/{len(r)} | {avg('cer'):.3f} | {avg('cer_noacc'):.3f} | "
              f"{avg('cer') - avg('cer_noacc'):.3f} | {(sum(nums) / len(nums)) if nums else float('nan'):.2f} | "
              f"{avg('sec'):.2f} |")
    if any(not x["ok"] for x in rows):
        print("\nunavailable = engine not installed / not allowed (datalab: set DATALAB_API_KEY)")
    if args.out:
        args.out.write_text(json.dumps(rows, ensure_ascii=False, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
