from __future__ import annotations

import functools

from langchain_core.tools import BaseTool, StructuredTool

from common.config import Config
from phases.investigator.schema import Resolver, Tool
from phases.investigator.tools import content, links, market, places, vietqr, web
from phases.investigator.tools.risk_detection import reputation

REGISTRY: dict[str, Tool] = {t.name: t for m in (content, web, links, reputation, market, vietqr, places)
                             for t in m.TOOLS}

TOOL_NAMES: tuple[str, ...] = tuple(REGISTRY)


def _permitted(tool: Tool, config: Config) -> bool:
    if tool.name == "phish_agent" and not config.phish_agent.enabled:
        return False
    ac = config.assistant
    return tool.permission is None or bool(getattr(ac, tool.permission))


def _available_tools(config: Config) -> list[Tool]:
    return [t for t in REGISTRY.values() if t.name in config.assistant.allowed_tools and _permitted(t, config)]


def enabled_tools(config: Config) -> list[dict]:
    return [{"name": t.name, "description": t.description, "parameters": t.parameters}
            for t in _available_tools(config)]


def call_tool(name: str, arguments: dict, config: Config, resolver: Resolver = None) -> dict:
    tool = REGISTRY.get(name)
    if tool is None:
        return {"error": f"unknown tool: {name}"}
    if name not in config.assistant.allowed_tools:
        return {"error": f"tool not allowed: {name}"}
    if not _permitted(tool, config):
        return {"error": f"permission denied: {name} (enable it in Settings)"}
    try:
        return tool.fn(arguments or {}, config, resolver)
    except Exception as exc:  # noqa: BLE001 — a tool must never crash the loop
        return {"status": "tool_error", "detail": type(exc).__name__, "error": f"{type(exc).__name__}: {exc}"}


def _agent_call(name: str, config: Config, **kwargs) -> dict:
    return call_tool(name, kwargs, config, resolver=None)


def make_tools(config: Config) -> list[BaseTool]:
    return [StructuredTool.from_function(func=functools.partial(_agent_call, t.name, config), name=t.name,
                                         description=t.description, args_schema=t.parameters)
            for t in _available_tools(config)]
