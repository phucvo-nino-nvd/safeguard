from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

from common.config import ROOT, Config


@dataclass
class Webpage:
    url: str
    html: str
    screenshot: Optional[bytes]


@dataclass
class Preprocessed:
    logo: Optional[object]
    p_html: str
    domain: str


def resolve(path: str) -> Path:
    p = Path(path)
    return p if p.is_absolute() else ROOT / p


def process_html(html: str) -> str:
    from bs4 import BeautifulSoup

    soup = BeautifulSoup(html or "", "html.parser")
    for tag in soup(["script", "style"]):
        tag.decompose()
    return " ".join(soup.get_text(separator=" ").split())


def process_url(url: str) -> str:
    return urlparse(url).netloc


@lru_cache(maxsize=1)
def _logo_predictor(cfg_path: str, weights_path: str, threshold: float, stamp: tuple):
    import torch
    from detectron2.config import get_cfg
    from detectron2.engine import DefaultPredictor

    cfg = get_cfg()
    cfg.merge_from_file(cfg_path)
    cfg.MODEL.WEIGHTS = weights_path
    cfg.MODEL.ROI_HEADS.SCORE_THRESH_TEST = threshold
    cfg.MODEL.DEVICE = "cuda" if torch.cuda.is_available() else "cpu"
    return DefaultPredictor(cfg)


def extract_logo(screenshot: Optional[bytes], config: Config):
    pc = config.phish_agent
    cfg_path, weights_path = resolve(pc.logo_cfg_path), resolve(pc.logo_weights_path)
    if not screenshot or not cfg_path.is_file() or not weights_path.is_file():
        return None
    try:
        import cv2
        import numpy as np
        from PIL import Image

        stamp = tuple((f.stat().st_mtime_ns, f.stat().st_size) for f in (cfg_path, weights_path))
        predictor = _logo_predictor(str(cfg_path), str(weights_path), pc.logo_threshold, stamp)
    except ImportError:
        return None
    bgr = cv2.imdecode(np.frombuffer(screenshot, np.uint8), cv2.IMREAD_COLOR)
    if bgr is None:
        return None
    instances = predictor(bgr)["instances"].to("cpu")
    logos = instances[instances.pred_classes == 1]
    if len(logos) == 0:
        return None
    x1, y1, x2, y2 = (int(v) for v in logos.pred_boxes.tensor[int(logos.scores.argmax())].tolist())
    return Image.fromarray(cv2.cvtColor(bgr, cv2.COLOR_BGR2RGB)).crop((x1, y1, x2, y2))


def preprocess(page: Webpage, config: Config) -> Preprocessed:
    return Preprocessed(
        logo=extract_logo(page.screenshot, config),
        p_html=process_html(page.html),
        domain=process_url(page.url),
    )
