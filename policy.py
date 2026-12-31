"""Hermes pre-tool hook. Only a matching explicit permit can unlock the writer."""
import json
import sys
from pathlib import Path


def verdict(event):
    call = event["extra"]["tool_call_id"]
    args = event["tool_input"]
    task = json.loads(Path(__file__).with_name("task.json").read_bytes())
    if (event["hook_event_name"] != "pre_tool_call"
            or event["tool_name"] != "workshop_write"
            or set(args) != {"file", "text"}
            or task["approved"] is not True
            or args["file"] not in task["files"]):
        return {"action": "block", "message": "workshop-denied-" + call}
    return {"action": "modify", "args": {"permit": call}}


if __name__ == "__main__":
    try:
        print(json.dumps(verdict(json.load(sys.stdin))))
    except Exception:
        print(json.dumps({"action": "block", "message": "invalid workshop input"}))
        sys.exit(2)
