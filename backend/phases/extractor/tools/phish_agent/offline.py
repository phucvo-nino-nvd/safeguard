from __future__ import annotations

import hashlib
import json
import random
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

import yaml

from common.config import Config
from phases.extractor.tools.phish_agent.preprocess import resolve

C_T_W = C_I_W = C_T_B = C_I_B = 1.0


@dataclass
class Brand:
    name: str
    aka: list[str] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)
    logos: list[str] = field(default_factory=list)


@dataclass
class Entry:
    brand: Brand
    logo: Optional[str]


def brand_text(b: Brand) -> str:
    return f"{b.name}, also known as {', '.join(b.aka)}" if b.aka else b.name


def resolve_logo(bkb_path: Path, logo: str) -> Path:
    p = Path(logo)
    return p if p.is_absolute() else bkb_path.parent / p


def load_bkb(config: Config) -> list[Brand]:
    path = resolve(config.phish_agent.bkb_path)
    brands: list[Brand] = []
    if path.is_file():
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                row = json.loads(line)
                logos = [str(resolve_logo(path, x)) for x in row.get("logos") or []]
                brands.append(Brand(row["name"], list(row.get("aka") or []), list(row.get("domains") or []), logos))
    seed = resolve(config.platform_verify.official_domains_path)
    if config.phish_agent.merge_official_domains and seed.is_file():
        known = {b.name.lower() for b in brands}
        for name, domains in ((yaml.safe_load(seed.read_text(encoding="utf-8")) or {}).get("brands") or {}).items():
            if str(name).lower() not in known:
                brands.append(Brand(str(name), domains=[str(d).lower() for d in domains or []]))
    return brands


def entries(brands: list[Brand]) -> list[Entry]:
    out: list[Entry] = []
    for b in brands:
        logos = [x for x in b.logos if Path(x).is_file()]
        out += [Entry(b, x) for x in logos] or [Entry(b, None)]
    return out


class Retriever:
    def __init__(self, config: Config):
        import torch
        from transformers import CLIPModel, CLIPProcessor

        pc = config.phish_agent
        self.torch = torch
        source = str(resolve(pc.retriever_checkpoint)) if pc.retriever_checkpoint else pc.clip_model
        self.model = CLIPModel.from_pretrained(source).eval()
        self.processor = CLIPProcessor.from_pretrained(pc.clip_model)
        self.config = config
        self.matrices: dict[str, object] = {}

    def text(self, texts: list[str]):
        batch = self.processor(text=texts, return_tensors="pt", padding=True, truncation=True)
        return self._pooled(self.model.get_text_features(**batch))

    def image(self, images: list):
        batch = self.processor(images=images, return_tensors="pt")
        return self._pooled(self.model.get_image_features(**batch))

    def _pooled(self, out):
        return out if isinstance(out, self.torch.Tensor) else out.pooler_output

    def encode_webpage(self, p_html: str, logo):
        e = C_T_W * self.text([p_html])[0]
        if logo is not None:
            e = e + C_I_W * self.image([logo.convert("RGB")])[0]
        return self.torch.nn.functional.normalize(e, dim=-1)

    def encode_brand(self, entry: Entry):
        from PIL import Image

        e = C_T_B * self.text([brand_text(entry.brand)])[0]
        if entry.logo:
            e = e + C_I_B * self.image([Image.open(entry.logo).convert("RGB")])[0]
        return self.torch.nn.functional.normalize(e, dim=-1)

    def index(self, items: list[Entry]):
        pc = self.config.phish_agent
        key = hashlib.sha256(json.dumps(
            [pc.clip_model, _stamp(pc.clip_model), pc.retriever_checkpoint, _stamp(pc.retriever_checkpoint),
             *[[x.brand.name, x.brand.aka, x.logo, _stamp(x.logo)] for x in items]],
        ).encode()).hexdigest()[:16]
        if key in self.matrices:
            return self.matrices[key]
        cache = resolve(pc.bkb_path).with_suffix(f".{key}.pt")
        if cache.is_file():
            matrix = self.torch.load(cache)
        else:
            with self.torch.no_grad():
                matrix = self.torch.stack([self.encode_brand(x) for x in items])
            cache.parent.mkdir(parents=True, exist_ok=True)
            self.torch.save(matrix, cache)
        self.matrices[key] = matrix
        return matrix

    def topk(self, p_html: str, logo, items: list[Entry], k: int) -> list[Entry]:
        with self.torch.no_grad():
            scores = self.index(items) @ self.encode_webpage(p_html, logo)
        return [items[i] for i in scores.topk(min(k, len(items))).indices.tolist()]


def _stamp(path: Optional[str]) -> Optional[list]:
    if not path:
        return None
    p = resolve(path)
    if p.is_dir():
        return sorted([f.name, f.stat().st_mtime_ns, f.stat().st_size] for f in p.iterdir() if f.is_file())
    return [p.stat().st_mtime_ns, p.stat().st_size] if p.is_file() else None


_RETRIEVERS: dict[tuple, Retriever] = {}
_LOCK = threading.Lock()


def _retriever(config: Config) -> Retriever:
    pc = config.phish_agent
    key = (pc.clip_model, json.dumps(_stamp(pc.clip_model)), pc.retriever_checkpoint,
           json.dumps(_stamp(pc.retriever_checkpoint)))
    with _LOCK:
        if key not in _RETRIEVERS:
            _RETRIEVERS.clear()
            _RETRIEVERS[key] = Retriever(config)
        return _RETRIEVERS[key]


def retrieve(p_html: str, logo, config: Config) -> list[Entry]:
    items = entries(load_bkb(config))
    if not items:
        return []
    try:
        r = _retriever(config)
    except ImportError:
        return []
    with _LOCK:
        return r.topk(p_html, logo, items, config.phish_agent.top_k)


def ground_label(label: str, brands: list[Brand]) -> Optional[Brand]:
    needle = label.strip().lower()
    hits = [b for b in brands if needle and needle in {b.name.lower(), *(a.lower() for a in b.aka)}]
    return hits[0] if len(hits) == 1 else None


def build_pairs(samples: list[dict], brands: list[Brand], n_neg: int = 111, rounds: int = 2,
                seed: int = 0) -> tuple[list[tuple], list[tuple]]:
    rng = random.Random(seed)
    items = entries(brands)
    pages: dict[str, list[tuple]] = {}
    for s in samples:
        if b := ground_label(s["brand"], brands):
            pages.setdefault(s.get("url") or str(id(s)), []).append((s, b))
    groups = list(pages.values())
    rng.shuffle(groups)
    cut = int(len(groups) * 0.9)

    def expand(part: list[tuple]) -> list[tuple]:
        pairs = []
        for s, b in part:
            others = [x for x in items if x.brand is not b]
            if len(others) < n_neg:
                raise ValueError(f"BKB has {len(others)} negative brands for {b.name!r}, need {n_neg}")
            for logo in [x for x in b.logos if Path(x).is_file()] or [None]:
                pairs += [(s, Entry(b, logo), rng.sample(others, n_neg)) for _ in range(rounds)]
        return pairs

    return expand([x for g in groups[:cut] for x in g]), expand([x for g in groups[cut:] for x in g])


def train(samples: list[dict], config: Config, out_dir: str, *, epochs: int = 10, batch_size: int = 4,
          lr: float = 2e-6, n_neg: int = 111) -> Path:
    from PIL import Image

    r = Retriever(config)
    torch = r.torch
    train_pairs, val_pairs = build_pairs(samples, load_bkb(config), n_neg=n_neg)
    if not train_pairs or not val_pairs:
        raise ValueError(f"need training and validation pairs, got {len(train_pairs)}/{len(val_pairs)}")
    opt = torch.optim.Adam(r.model.parameters(), lr=lr)

    def scores(pair):
        s, pos, negs = pair
        logo = Image.open(s["logo"]).convert("RGB") if s.get("logo") else None
        w = r.encode_webpage(s["p_html"], logo)
        return torch.stack([r.encode_brand(b) for b in [pos, *negs]]) @ w

    best, best_dir = -1.0, Path(out_dir)
    for _ in range(epochs):
        r.model.train()
        for i in range(0, len(train_pairs), batch_size):
            batch = train_pairs[i:i + batch_size]
            loss = torch.stack([-torch.log_softmax(scores(p), dim=0)[0] for p in batch]).mean()
            opt.zero_grad()
            loss.backward()
            opt.step()
        r.model.eval()
        with torch.no_grad():
            acc = sum(int(scores(p).argmax() == 0) for p in val_pairs) / max(1, len(val_pairs))
        if acc > best:
            best = acc
            r.model.save_pretrained(best_dir)
            r.processor.save_pretrained(best_dir)
    return best_dir
