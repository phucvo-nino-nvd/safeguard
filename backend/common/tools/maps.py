from __future__ import annotations

import os
import re
import time
from typing import Optional

from common.runtime import LOOKUP_CACHE_TTL, LOOKUP_TIMEOUT, LOOKUP_USER_AGENT, TTLCache, http_get, http_post


_geo = TTLCache(max_size=512, ttl_seconds=LOOKUP_CACHE_TTL)
_geo_last = [0.0]
_HOUSE_NO = re.compile(r"^\s*(?:số\s*)?\d+[\w/-]*\s*,?\s*", re.IGNORECASE)
_NOISE = re.compile(r"[()]|\bmới\b", re.IGNORECASE)


def _nominatim(query: str) -> Optional[dict]:
    wait = _geo_last[0] + 1.1 - time.monotonic()
    if wait > 0:
        time.sleep(wait)
    _geo_last[0] = time.monotonic()
    r = http_get("https://nominatim.openstreetmap.org/search",
                 params={"q": query, "format": "jsonv2", "countrycodes": "vn", "limit": 1,
                         "addressdetails": 1, "accept-language": "vi"},
                 headers={"User-Agent": LOOKUP_USER_AGENT}, timeout=LOOKUP_TIMEOUT)
    r.raise_for_status()
    rows = r.json()
    return rows[0] if rows else None


def geocode(place: str) -> tuple[str, Optional[str], Optional[str], Optional[str]]:
    q = " ".join(_NOISE.sub(" ", place).split())
    norm_key = q.lower()
    cached = _geo.get(norm_key)
    if cached is not None:
        return cached
    try:
        row = _nominatim(q)
        street = _HOUSE_NO.sub("", q)
        if row is None and street != q:
            row = _nominatim(street)
    except Exception as exc:  # noqa: BLE001
        return "tool_error", type(exc).__name__, None, None
    if row is None:
        res = ("miss", None, None, None)
    else:
        a = row.get("address") or {}
        area = a.get("state") or a.get("city")
        local = a.get("suburb") or a.get("quarter") or a.get("city_district") or a.get("town") or a.get("county")
        res = ("ok", ", ".join(x for x in (local, area) if x) or None, area, a.get("ISO3166-2-lvl4"))
    _geo.set(norm_key, res, ttl_seconds=LOOKUP_CACHE_TTL)
    return res


_places = TTLCache(max_size=512, ttl_seconds=LOOKUP_CACHE_TTL)
_PLACE_FIELDS = ",".join(f"places.{f}" for f in (
    "id", "displayName", "formattedAddress", "types", "rating", "userRatingCount", "reviews", "googleMapsUri"))


def place_search(query: str) -> tuple[str, list[dict]]:
    place_key = os.environ.get("GOOGLE_PLACE_API_KEY")
    key = place_key or os.environ.get("GOOGLE_VISION_API_KEY")
    if not key:
        return "not_checked", []
    norm_q = " ".join((query or "").split()).lower()
    cached = _places.get(norm_q)
    if cached is not None:
        return cached
    try:
        r = http_post("https://places.googleapis.com/v1/places:searchText",
                      json={"textQuery": query, "languageCode": "vi", "regionCode": "VN", "pageSize": 3},
                      headers={"X-Goog-Api-Key": key, "X-Goog-FieldMask": _PLACE_FIELDS, "User-Agent": LOOKUP_USER_AGENT},
                      timeout=LOOKUP_TIMEOUT)
        if r.status_code == 403:
            return "tool_error", [{
                "error": (
                    "GOOGLE_PLACE_API_KEY bị từ chối quyền (403 — cần bật Places API New)"
                    if place_key
                    else "GOOGLE_VISION_API_KEY chưa được bật Places API (New) trên Google Cloud"
                )
            }]
        if r.status_code == 429:
            return "tool_error", [{"error": "hết quota Google Places API"}]
        r.raise_for_status()
        res = ("ok", r.json().get("places", []))
    except Exception as exc:  # noqa: BLE001
        return "tool_error", [{"error": type(exc).__name__}]
    _places.set(norm_q, res, ttl_seconds=LOOKUP_CACHE_TTL)
    return res
