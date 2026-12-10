from __future__ import annotations

import argparse
import csv
import io
import json
import os
import threading
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Optional
from urllib.parse import quote, urlparse

import requests

from common.config import Config, load_config
from common.domains import registered_domain
from phases.extractor.tools.phish_agent.preprocess import resolve

NARROW = {
    "Q22687": "bank", "Q650241": "financial institution", "Q1956140": "payment service provider",
    "Q25401607": "cryptocurrency exchange", "Q1147226": "digital wallet",
    "Q19967801": "online service", "Q1641122": "online service provider",
    "Q2401749": "telecommunications company", "Q1941618": "mobile network operator",
    "Q11371": "internet service provider",
    "Q4382945": "online shop", "Q3390477": "online marketplace",
    "Q3220391": "social networking service", "Q202833": "social media",
    "Q1529128": "postal service", "Q848466": "courier",
    "Q327333": "government agency",
    "Q186165": "web portal",
    "Q210167": "video game developer", "Q1137109": "video game publisher",
    "Q770881": "online casino", "Q664702": "bookmaker",
}
GENERAL = {"Q4830453": "business", "Q891723": "public company", "Q6881511": "enterprise"}
EXCLUDE = {"Q2203769": "file synchronization", "Q62694393": "URL shortener", "Q30849": "blog",
           "Q1073015": "domain name registrar"}
ETA = 50_000
_DETECT = threading.Lock()

SPARQL = "https://query.wikidata.org/sparql"
WIKIDATA = "https://www.wikidata.org/w/api.php"
TRANCO = "https://tranco-list.eu/top-1m.csv.zip"
UA = os.environ.get("WIKIMEDIA_USER_AGENT", "phishagent-bkb-builder/1.0 (research script)")


def _get(url: str, headers: Optional[dict] = None, **kw) -> requests.Response:
    for i in range(5):
        r = requests.get(url, headers={"User-Agent": UA, **(headers or {})}, timeout=120, **kw)
        if r.status_code not in (429, 500, 502, 503, 504) or i == 4:
            r.raise_for_status()
            return r
        time.sleep(int(r.headers.get("Retry-After", 0) or 0) or 5 * (i + 1))
    raise AssertionError


def sparql(query: str) -> list[dict]:
    r = _get(SPARQL, params={"query": query}, headers={"Accept": "application/sparql-results+json"})
    time.sleep(1)
    return [{k: v["value"].rsplit("/", 1)[-1] if v["type"] == "uri" else v["value"] for k, v in b.items()}
            for b in r.json()["results"]["bindings"]]


def host(url: str) -> Optional[str]:
    h = urlparse(url.strip()).hostname
    return h.lower().rstrip(".") if h else None


def tranco_ranks(cache: Path) -> dict[str, int]:
    if not cache.is_file():
        cache.write_bytes(_get(TRANCO).content)
    with zipfile.ZipFile(cache) as z:
        rows = csv.reader(io.TextIOWrapper(z.open(z.namelist()[0]), encoding="utf-8"))
        return {d.lower(): int(rank) for rank, d in rows}


def narrow_ids() -> set[str]:
    ids: set[str] = set()
    for c in NARROW:
        classes = [c, *(r["c"] for r in sparql(f"SELECT ?c WHERE {{ ?c wdt:P279 wd:{c} }}"))]
        for i in range(0, len(classes), 50):
            values = " ".join(f"wd:{x}" for x in classes[i:i + 50])
            ids |= {r["b"] for r in sparql(f"SELECT DISTINCT ?b WHERE {{ VALUES ?c {{ {values} }} "
                                           f"?b wdt:P31 ?c ; wdt:P856 [] }}")}
    return ids


def popular(rows: list[dict], ranks: dict[str, int], eta: int = ETA) -> set[str]:
    best: dict[str, int] = {}
    for r in rows:
        rank = ranks.get(registered_domain(host(r["site"])) or "")
        if rank is not None:
            best[r["b"]] = min(rank, best.get(r["b"], rank))
    return {b for b, rank in best.items() if rank <= eta}


def popular_ids(ranks: dict[str, int]) -> set[str]:
    ids: set[str] = set()
    for c in GENERAL:
        ids |= popular(sparql(f"SELECT ?b ?site WHERE {{ ?b wdt:P31 wd:{c} ; wdt:P856 ?site }}"), ranks)
    return ids


def entities(ids: list[str], props: str = "labels|aliases|claims") -> dict[str, dict]:
    out: dict[str, dict] = {}
    for i in range(0, len(ids), 50):
        r = _get(WIKIDATA, params={"action": "wbgetentities", "ids": "|".join(ids[i:i + 50]),
                                   "props": props, "format": "json"})
        out.update({k: v for k, v in r.json().get("entities", {}).items() if "missing" not in v})
        time.sleep(0.5)
    return out


def claim_values(entity: dict, prop: str) -> list:
    out = []
    for c in entity.get("claims", {}).get(prop, []):
        v = c.get("mainsnak", {}).get("datavalue", {}).get("value")
        if v is not None:
            out.append(v["id"] if isinstance(v, dict) and "id" in v else v)
    return out


def parents(entity: dict) -> list[str]:
    return claim_values(entity, "P127") + claim_values(entity, "P749")


def to_brand(entity: dict, parent_entities: dict[str, dict]) -> Optional[dict]:
    if set(claim_values(entity, "P31")) & EXCLUDE.keys():
        return None
    labels = entity.get("labels", {})
    name = (labels.get("en") or labels.get("mul") or next(iter(labels.values()), {})).get("value")
    if not name:
        return None
    seen, aka = {name.lower()}, []
    names = [x["value"] for x in labels.values()] + [a["value"] for v in entity.get("aliases", {}).values() for a in v]
    for n in names:
        if n.lower() not in seen:
            seen.add(n.lower())
            aka.append(n)
    sites = claim_values(entity, "P856") + [s for p in parents(entity)
                                            for s in claim_values(parent_entities.get(p, {}), "P856")]
    domains = list(dict.fromkeys(h for s in sites if isinstance(s, str) and (h := host(s))))
    if not domains:
        return None
    return {"qid": entity["id"], "name": name, "aka": aka, "domains": domains,
            "commons_logos": claim_values(entity, "P154")}


def safe_browsing_flagged(domains: list[str]) -> set[str]:
    key = os.environ.get("SAFE_BROWSING_API_KEY")
    if not key:
        print("SAFE_BROWSING_API_KEY not set: blacklist check skipped")
        return set()
    flagged: set[str] = set()
    for i in range(0, len(domains), 500):
        body = {"client": {"clientId": "phishagent-bkb", "clientVersion": "1.0"},
                "threatInfo": {"threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE",
                                               "POTENTIALLY_HARMFUL_APPLICATION"],
                               "platformTypes": ["ANY_PLATFORM"], "threatEntryTypes": ["URL"],
                               "threatEntries": [{"url": f"https://{d}/"} for d in domains[i:i + 500]]}}
        r = requests.post("https://safebrowsing.googleapis.com/v4/threatMatches:find", json=body,
                          headers={"X-Goog-Api-Key": key}, timeout=60)
        r.raise_for_status()
        flagged |= {h for m in r.json().get("matches", []) if (h := host(m["threat"]["url"]))}
    return flagged


def save_png(data: bytes, path: Path) -> bool:
    from PIL import Image

    try:
        Image.open(io.BytesIO(data)).convert("RGBA").save(path, format="PNG")
        return True
    except Exception:  # noqa: BLE001
        return False


def commons_logos(b: dict, logo_dir: Path) -> list[Path]:
    out = []
    for i, f in enumerate(b["commons_logos"]):
        path = logo_dir / f"{b['qid']}_wd{i}.png"
        if not path.is_file():
            try:
                r = _get(f"https://commons.wikimedia.org/wiki/Special:FilePath/{quote(f.replace(' ', '_'))}",
                         params={"width": 300})
            except requests.RequestException:
                continue
            if not save_png(r.content, path):
                continue
        out.append(path)
    return out


def detected_logos(b: dict, logo_dir: Path, config: Config) -> list[Path]:
    from phases.extractor.tools.phish_agent.capture import capture
    from phases.extractor.tools.phish_agent.preprocess import extract_logo

    out = []
    for i, d in enumerate(b["domains"]):
        path = logo_dir / f"{b['qid']}_dl{i}.png"
        if not path.is_file():
            page = capture(f"https://{d}", config)
            with _DETECT:
                logo = extract_logo(page.screenshot, config) if page else None
            if logo is None:
                continue
            logo.save(path, format="PNG")
        out.append(path)
    return out


def search_logos(b: dict, logo_dir: Path) -> list[Path]:
    key = os.environ.get("TAVILY_API_KEY")
    if not key:
        return []
    try:
        r = requests.post("https://api.tavily.com/search", json={"query": f"{b['name']} logo", "include_images": True},
                          headers={"Authorization": f"Bearer {key}"}, timeout=30)
        r.raise_for_status()
    except requests.RequestException:
        return []
    owned = {registered_domain(d) for d in b["domains"]}
    out = []
    for i, img in enumerate(r.json().get("images") or []):
        url = img.get("url") if isinstance(img, dict) else img
        if not url or registered_domain(host(url)) not in owned:
            continue
        path = logo_dir / f"{b['qid']}_si{i}.png"
        if not path.is_file():
            try:
                data = requests.get(url, headers={"User-Agent": UA}, timeout=30).content
            except requests.RequestException:
                continue
            if not save_png(data, path):
                continue
        out.append(path)
    return out


def build(out: Path, config: Config, detect: bool = True, search: bool = True) -> int:
    out.parent.mkdir(parents=True, exist_ok=True)
    logo_dir = out.parent / "logos"
    logo_dir.mkdir(exist_ok=True)
    ranks = tranco_ranks(out.parent / "tranco-top-1m.csv.zip")
    ids = sorted(narrow_ids() | popular_ids(ranks), key=lambda q: int(q[1:]))
    print(f"{len(ids)} candidate brands")
    ents = entities(ids)
    parent_ids = sorted({p for e in ents.values() for p in parents(e)} - ents.keys())
    parent_ents = {**ents, **entities(parent_ids, props="claims")}
    brands = [b for e in ents.values() if (b := to_brand(e, parent_ents))]
    flagged = safe_browsing_flagged(sorted({d for b in brands for d in b["domains"]}))
    for b in brands:
        b["domains"] = [d for d in b["domains"] if d not in flagged]
    brands = [b for b in brands if b["domains"]]
    print(f"{len(brands)} brands after exclusions and blacklist check")

    def logos(b: dict) -> list[str]:
        paths = commons_logos(b, logo_dir)
        paths += detected_logos(b, logo_dir, config) if detect else []
        paths += search_logos(b, logo_dir) if search else []
        return [str(p.relative_to(out.parent)) for p in paths]

    with ThreadPoolExecutor(max_workers=4) as pool:
        all_logos = list(pool.map(logos, brands))
    with out.open("w", encoding="utf-8") as f:
        for b, ls in zip(brands, all_logos):
            row = {"qid": b["qid"], "name": b["name"], "aka": b["aka"], "domains": b["domains"], "logos": ls}
            f.write(json.dumps(row, ensure_ascii=False) + "\n")
    print(f"wrote {len(brands)} brands, {sum(map(len, all_logos))} logos to {out}")
    return len(brands)


def main() -> None:
    config = load_config()
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, default=resolve(config.phish_agent.bkb_path))
    ap.add_argument("--no-detect-logos", action="store_true")
    ap.add_argument("--no-search-logos", action="store_true")
    args = ap.parse_args()
    build(args.out, config, detect=not args.no_detect_logos, search=not args.no_search_logos)


if __name__ == "__main__":
    main()
