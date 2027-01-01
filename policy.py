"""The Step 1 proof hook. All paths and command lines use exact spellings."""
import json
import os
from pathlib import Path
import re
import sys

WRITER = "workshop_write"
DIAGNOSTIC_FIXTURE = "owned.txt"


def task_ok(task):
    return (task.get("approved") is True and task.get("id") == "step-1-isolation-proof"
            and task.get("revision") == "1" and task.get("files") == ["witness.txt"])


def commands(app):
    """Only these complete commands may reach the local Hermes terminal."""
    native = Path(os.environ["SystemRoot"]) / "System32" / "whoami.exe"
    git = Path(os.environ["ProgramFiles"]) / "Git" / "usr" / "bin"
    python = app.parent / "python" / "python.exe"
    check = app / "test_gate.py"
    return {
        "whoami.exe": 30,
        'cygpath -am "$(type -P whoami.exe)"': 30,
        f'"{(git / "whoami.exe").as_posix()}"': 30,
        f'"{native.as_posix()}"': 30,
        f'"{native.as_posix()}" /user /fo csv /nh': 30,
        f'"{python.as_posix()}" -I -B "{check.as_posix()}"': 70,
    }


def text_file(path, folder, proof):
    # Reject aliases, drive-relative names, streams and traversal before any I/O.
    if type(path) is not str:
        return False
    leaf = path.rsplit("/", 1)[-1]
    return (re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,63}\.txt", leaf) is not None
            and not os.path.isreserved(leaf) and (not proof or leaf == "witness.txt")
            and path == (folder / leaf).as_posix())


def allowed(tool, args, mode, folder, app):
    """Validate the request shape before checking the task's specific fixture."""
    if type(args) is not dict or mode not in ("proof", "diagnostic"):
        return False
    if tool == WRITER:
        return (mode == "proof" and args.keys() == {"file", "text"}
                and args["file"] == "witness.txt" and type(args["text"]) is str
                and len(args["text"]) <= 4096)
    if tool == "terminal":
        return (mode == "diagnostic" and args.keys() == {"command", "timeout", "workdir"}
                and args["workdir"] == folder.as_posix() and type(args["command"]) is str
                and type(args["timeout"]) is int
                and commands(app).get(args["command"]) == args["timeout"])
    if tool not in ("patch", "read_file") or not text_file(args.get("path"), folder, mode == "proof"):
        return False
    if tool == "read_file":
        return (args.keys() == {"path"} or (args.keys() == {"path", "limit"}
                and type(args["limit"]) is int and 1 <= args["limit"] <= 2000))
    return (args.keys() == {"path", "old_string", "new_string"}
            and all(type(args[k]) is str and 0 < len(args[k]) <= 4096
                    and not any(c in args[k] for c in "\r\n\0") for k in ("old_string", "new_string"))
            and args["old_string"] != args["new_string"])


def authorized(tool, args, mode, folder, app):
    if not allowed(tool, args, mode, folder, app):
        return False
    if mode == "diagnostic" and tool in ("read_file", "patch"):
        return args["path"] == (folder / DIAGNOSTIC_FIXTURE).as_posix()
    return True


def refusal(tool, call):
    if tool == WRITER:
        return "workshop-denied-" + call
    return f"workshop policy refused {tool} {call}"


def verdict(event, app):
    extra = event["extra"]
    call, nonce = extra["tool_call_id"], extra["workshop_nonce"]
    if (event["hook_event_name"] != "pre_tool_call"
            or not re.fullmatch("[0-9a-f]{48}", call)
            or not re.fullmatch("[0-9a-f]{48}", nonce)
            or not task_ok(json.loads((app / "task.json").read_bytes()))):
        raise ValueError("invalid hook event or task")
    tool = event["tool_name"]
    if not authorized(tool, event["tool_input"], extra["workshop_mode"], Path(extra["workshop_dir"]), app):
        return {"action": "block", "message": refusal(tool, call)}
    return {"action": "modify", "args": {"permit": nonce}}


if __name__ == "__main__":
    try:
        # The launcher supplies the immutable control directory, even for a fault copy.
        event = json.loads(sys.stdin.buffer.read(65536))
        print(json.dumps(verdict(event, Path(sys.argv[1]))))
    except Exception:
        print(json.dumps({"action": "block", "message": "invalid workshop input"}))
        sys.exit(2)
