from __future__ import annotations

from common.config import Config
from phases.investigator.schema import Resolver, Tool, params


def _t_check_market_price(args: dict, config: Config, resolver: Resolver) -> dict:
    from common.tools.market_price import check_market_price
    from common.schema import Fact, TransactionFacts

    product = (args.get("product") or "").strip()
    price = int(args.get("asking_price_vnd") or 0)
    deal_type = args.get("deal_type") if args.get("deal_type") in ("electronics", "lodging", "rental") else "other"
    facts = TransactionFacts(
        deal_type=deal_type,
        product=Fact(value=product, source="agent", quote=product) if product else None,
        asking_price=Fact(value=str(price), source="agent", quote=str(price)),
        asking_price_vnd=price,
    )
    findings, checks = check_market_price(facts, config)
    if not checks:
        return {"status": "not_checked", "detail": "need a product name and a positive price"}
    c = checks[0]
    ev = findings[0].evidence if findings else {}
    return {
        "status": "no_match" if c.status == "miss" else c.status,
        "detail": c.detail,
        "url": c.url,
        **{k: ev[k] for k in ("min_vnd", "median_vnd", "max_vnd", "diff_pct", "sample_count", "sources") if k in ev},
    }


TOOLS = [
    Tool("check_market_price", "allow_web_search",
         "So giá rao (VND) với giá thị trường của món hàng tìm được trên web. Dùng "
         "deal_type 'lodging' cho một đêm khách sạn/homestay, còn lại món hàng được định giá như đồ cũ. "
         "status 'hit' = thấp đáng ngờ so với thị trường, 'ok' = nằm trong khoảng giá thị trường (trả về median/min/max).",
         params({"product": {"type": "string"},
               "asking_price_vnd": {"type": "integer"},
               "deal_type": {"type": "string", "enum": ["electronics", "lodging", "rental", "other"]}},
              ["product", "asking_price_vnd"]),
         _t_check_market_price),
]
