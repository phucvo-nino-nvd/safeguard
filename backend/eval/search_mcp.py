"""Expose the benchmark's shared SearXNG search to Codex over stdio."""
import os
import sys
from pathlib import Path

from mcp.server.fastmcp import FastMCP

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from common.config import load_config
from common.tools.websearch import web_search as search

cfg = load_config()
if not os.environ.get("SEARXNG_URL"):
    raise RuntimeError("SEARXNG_URL is required")
cfg.assistant.benchmark_cache_path = os.environ["SEARCH_CACHE_DB"]
server = FastMCP("searxng")


@server.tool()
def web_search(query: str) -> list[dict]:
    """Search the web for public facts about a domain, brand or claim. Never include private data."""
    return search(query, cfg, strict=True)


if __name__ == "__main__":
    server.run(transport="stdio")
