"""Build the two Vietnamese evaluation sets locally. Never visit URLs in the data."""
import csv
import hashlib
import io
import json
import re
import subprocess
from collections import Counter
from pathlib import Path
from zipfile import ZipFile

DATA = Path(__file__).resolve().parent / "data"
KAGGLE = "https://www.kaggle.com/api/v1/datasets/download/ngovanhh/vi-fraud-bench-vi?datasetVersionNumber=2"
MENDELEY = "https://data.mendeley.com/public-api/zip/b97hxbxtpd/download/5"
SCAM_FILES = {
    "ext_anti": "5d89ea623ffc37fac68ec3a6b7c6462f43105c73e8f311f0e05baef5aa83e736",
    "ext_thormia": "2404a1e1bbecfb3537ae3adb2e9acfa86c96c69eeebd02d0b7468efc7f7ea282",
    "ext_phishvn": "1e533dfdbe7d627ab6a0127b8f33e6d78b900d0c81e47c150124089618250c8c",
}
PHISH_SHA = "4c610431fd275d8348695653eeacdece861dc7dc65ab09a2068d519247988968"


def archive(name, url):
    path = DATA / name
    if not path.exists():
        raw = subprocess.check_output(["curl", "-fsSL", "--max-time", "120", url])
        with ZipFile(io.BytesIO(raw)):
            path.write_bytes(raw)
    return ZipFile(path)


def checked(z, name, digest):
    data = z.read(name)
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError(f"Unexpected dataset version for {name}")
    return data


def scam_rows():
    with archive("bench.zip", KAGGLE) as z:
        for source, digest in SCAM_FILES.items():
            raw = checked(z, source + ".jsonl", digest)
            for row in map(json.loads, raw.splitlines()):
                yield source, row["text"].strip(), row["y"]


def phishing_rows():
    with archive("phish-all.zip", MENDELEY) as outer:
        name, = [n for n in outer.namelist() if n.endswith("/PhishVN_v3.1.1_open.zip")]
        raw = checked(outer, name, PHISH_SHA)
    with ZipFile(io.BytesIO(raw)) as z:
        with z.open("data/url_duplicates.csv") as f:
            drops = {r["drop_id"] for r in csv.DictReader(io.TextIOWrapper(f, encoding="utf-8"))}
        with z.open("data/splits/url_test.csv") as f:
            for row in csv.DictReader(io.TextIOWrapper(f, encoding="utf-8")):
                if row["id"] in drops or row["source"] not in {"tinnhiem_web", "tinnhiem_org", "tinnhiemmang"}:
                    continue
                # The original scheme is a collection artifact correlated with the label.
                url = re.sub(r"^https?://", "", row["url"].strip(), flags=re.I)
                yield "phishvn", "https://" + url, {"phishing": 1, "benign": 0}[row["label"]]


def build(rows):
    cases = {}
    for source, text, y in rows:
        if not text or y not in (0, 1):
            raise ValueError(f"Invalid sample in {source}")
        key = " ".join(text.lower().split()) if source != "phishvn" else text
        uid = hashlib.sha256(key.encode()).hexdigest()[:20]
        case = cases.setdefault(uid, dict(id=uid, source=source, scenario=text, y=y))
        if case["y"] != y:
            raise ValueError(f"Conflicting labels for {uid}")
    return sorted(cases.values(), key=lambda c: c["id"])


if __name__ == "__main__":
    DATA.mkdir(exist_ok=True)
    for task, rows in [("scam", scam_rows()), ("phishing", phishing_rows())]:
        cases = build(rows)
        with (DATA / f"{task}.jsonl").open("w", encoding="utf-8") as f:
            for case in cases:
                print(json.dumps(case, ensure_ascii=False), file=f)
        print(task, len(cases), Counter((c["source"], c["y"]) for c in cases))
