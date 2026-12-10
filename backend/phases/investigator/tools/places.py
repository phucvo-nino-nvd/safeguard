from __future__ import annotations

from common.config import Config
from phases.investigator.schema import Resolver, Tool, params


def _t_find_place(args: dict, config: Config, resolver: Resolver) -> dict:
    from detectors.live_intel import place_search

    status, places = place_search(args.get("query") or "")
    if status == "not_checked":
        return {"status": status, "detail": "missing GOOGLE_PLACE_API_KEY"}
    if status == "tool_error":
        return {"status": status, "detail": (places[0] if places else {}).get("error")}
    if not places:
        return {"status": "no_match", "detail": "no place found", "places": []}
    return {"status": "ok", "detail": None, "places": [{
        "name": (p.get("displayName") or {}).get("text"),
        "address": p.get("formattedAddress"),
        "types": p.get("types", []),
        "rating": p.get("rating"),
        "rating_count": p.get("userRatingCount"),
        "maps_url": p.get("googleMapsUri"),
        "reviews": [((r.get("text") or {}).get("text") or "")[:200] for r in (p.get("reviews") or [])[:3]],
    } for p in places]}


TOOLS = [
    Tool("find_place", "allow_web_search",
         "Tìm khách sạn, homestay hay shop trên Google Places để xác minh nó có thật. Trả về tên, địa chỉ, "
         "số sao, link Google Maps và vài đánh giá.",
         params({"query": {"type": "string", "description": "tên địa điểm kèm thành phố/địa chỉ"}}, ["query"]),
         _t_find_place),
]
