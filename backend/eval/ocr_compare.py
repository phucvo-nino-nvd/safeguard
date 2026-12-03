"""Measure Datalab OCR on your own screenshots, through the same code path the app uses.

Put images in a folder, each with a hand-typed ground truth next to it (``zalo1.png`` + ``zalo1.txt``),
then from backend/:

    .venv/bin/python -m eval.ocr_compare eval/datasets/ocr

Metrics (lower CER is better):
  cer        character error rate vs the truth (whitespace collapsed, case kept)
  cer_noacc  the same with Vietnamese accents stripped — the gap to ``cer`` is accent mistakes
  numbers    share of the truth's 3+ digit runs (amounts, account/phone numbers) read exactly
  sec        mean OCR time per image

Running it uploads the images to Datalab and needs DATALAB_API_KEY.
"""

from __future__ import annotations

import argparse
import json
import re
import time
import unicodedata
from pathlib import Path

from common.config import load_config
from common.textutils import levenshtein
from roles.extractor import intake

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


def run(data: bytes, cfg) -> tuple[str, float]:
    t = time.perf_counter()
    image, theme = intake._preprocess(data, cfg) if cfg.ocr.preprocess else (data, "unknown")
    return intake._run_ocr(image, cfg, theme, data).text, time.perf_counter() - t


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("folder", type=Path)
    ap.add_argument("--out", type=Path, help="write per-image results as JSON")
    args = ap.parse_args()

    cfg = load_config()
    cfg.assistant.allow_network = cfg.assistant.allow_cloud_ocr = True
    if not cfg.cloud_ocr_allowed():
        raise SystemExit("set DATALAB_API_KEY")

    pairs = [(p, p.with_suffix(".txt")) for p in sorted(args.folder.iterdir())
             if p.suffix.lower() in IMAGE_EXT and p.with_suffix(".txt").is_file()]
    if not pairs:
        raise SystemExit(f"no image + .txt pairs in {args.folder}")

    rows: list[dict] = []
    for img, txt in pairs:
        ref = norm(txt.read_text(encoding="utf-8"))
        text, sec = run(img.read_bytes(), cfg)
        hyp = norm(text)
        rows.append({"image": img.name, "sec": round(sec, 2), "cer": cer(hyp, ref),
                     "cer_noacc": cer(strip_accents(hyp), strip_accents(ref)),
                     "numbers": numbers_hit(hyp, ref), "text": hyp})
        print(f"  {img.name:<28} cer {rows[-1]['cer']:.3f}")

    avg = lambda k: sum(x[k] for x in rows) / len(rows)  # noqa: E731
    nums = [x["numbers"] for x in rows if x["numbers"] is not None]
    print(f"\n{len(rows)} images | cer {avg('cer'):.3f} | cer_noacc {avg('cer_noacc'):.3f} | "
          f"accent gap {avg('cer') - avg('cer_noacc'):.3f} | numbers "
          f"{(sum(nums) / len(nums)) if nums else float('nan'):.2f} | {avg('sec'):.2f} s/img")
    if args.out:
        args.out.write_text(json.dumps(rows, ensure_ascii=False, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
