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


def decision_options(tools: list[BaseTool], transaction: bool) -> tuple[dict, str]:
    """Build the constrained output and the model-visible tool list from the same permissions."""
    functions = [convert_to_openai_tool(t)["function"] for t in tools]
    if transaction:
        functions.append({"name": "check_transaction", "parameters": {"type": "object", "properties": {}},
                          "description": "Đối chiếu quy tắc giao dịch, VietQR và dấu hiệu trong hồ sơ đã có, không tra mạng."})
    catalog = []
    for fn in functions:
        params = fn["parameters"]
        args = []
        for key, spec in params.get("properties", {}).items():
            optional = "?" if key not in params.get("required", []) else ""
            choices = "=" + "|".join(map(str, spec["enum"])) if spec.get("enum") else ""
            args.append(f"{key}{optional}{choices}")
        catalog.append(f"- {fn['name']}({', '.join(args)}) — {fn.get('description', '')}")
    functions.append(convert_to_openai_tool(AgentVerdict)["function"] | {"name": "finish"})
    actions = []
    for fn in functions:
        actions.append({"type": "object", "properties": {
            "name": {"type": "string", "enum": [fn["name"]], "description": fn.get("description") or "Kết luận"},
            "arguments": _strict(fn["parameters"]),
        }, "required": ["name", "arguments"], "additionalProperties": False})
    schema = {"title": "InvestigationDecision", "type": "object", "properties": {"action": {"anyOf": actions}},
              "required": ["action"], "additionalProperties": False}
    return schema, "\n".join(catalog)
