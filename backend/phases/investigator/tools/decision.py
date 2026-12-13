"""One structured choice works even on providers without native tool calling."""
from __future__ import annotations

from langchain_core.tools import BaseTool
from langchain_core.utils.function_calling import convert_to_openai_tool

from phases.investigator.schema import AgentVerdict


def _strict(schema: dict) -> dict:
    if schema.get("type") == "object":
        required = schema.get("required", [])
        props = {k: _strict(v) if k in required else {"anyOf": [_strict(v), {"type": "null"}]}
                 for k, v in schema.get("properties", {}).items()}
        return {**schema, "properties": props, "required": list(props), "additionalProperties": False}
    if schema.get("type") == "array":
        return {**schema, "items": _strict(schema["items"])}
    return schema


def decision_schema(tools: list[BaseTool], transaction: bool) -> dict:
    functions = [convert_to_openai_tool(t)["function"] for t in tools]
    if transaction:
        functions.append({"name": "check_transaction", "parameters": {"type": "object", "properties": {}},
                          "description": "Đối chiếu quy tắc giao dịch, VietQR và dấu hiệu trong hồ sơ đã có, không tra mạng."})
    functions.append(convert_to_openai_tool(AgentVerdict)["function"] | {"name": "finish"})
    actions = []
    for fn in functions:
        actions.append({"type": "object", "properties": {
            "name": {"type": "string", "enum": [fn["name"]], "description": fn.get("description") or "Kết luận"},
            "arguments": _strict(fn["parameters"]),
        }, "required": ["name", "arguments"], "additionalProperties": False})
    return {"title": "InvestigationDecision", "type": "object", "properties": {"action": {"anyOf": actions}},
            "required": ["action"], "additionalProperties": False}
