"""The tiny JSON protocol between the agent loop and any model backend."""
from __future__ import annotations

import json
import re

TOOL_RESULT_RE = re.compile(r"^TOOL_RESULT\[(\w+)\]: (.*)$", re.S)


def format_tool_result(tool: str, result: str) -> str:
    return f"TOOL_RESULT[{tool}]: {result}"


def _first_json(raw: str):
    decoder = json.JSONDecoder()
    for m in re.finditer(r"\{", raw):
        try:
            obj, _ = decoder.raw_decode(raw[m.start():])
            return obj
        except ValueError:
            continue
    return None


def parse_action(raw: str):
    """Return ("tool", name, args) or ("final", text, None).

    Anything that is not a recognisable tool call is treated as the final answer,
    so a chatty model never crashes the loop.
    """
    obj = _first_json(raw)
    if isinstance(obj, dict):
        if "tool" in obj:
            args = obj.get("args", {})
            return ("tool", str(obj["tool"]), args if isinstance(args, dict) else {})
        if "final" in obj:
            return ("final", str(obj["final"]), None)
    return ("final", raw.strip(), None)
