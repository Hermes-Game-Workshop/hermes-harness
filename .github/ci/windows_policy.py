"""Synthetic policy contract. No dispatcher, real tools or worker account."""
import json
import os
import re
import subprocess
from contextlib import contextmanager
from pathlib import Path
from uuid import uuid4


def probe(run):
    root = "C:/Synthetic folder"
    task = {"approved": True, "id": "step-1-isolation-proof", "revision": "1", "files": ["witness.txt"]}
    call, nonce = "25" * 24, "a6" * 24
    context = {"tool_call_id": call, "workshop_nonce": nonce,
               "workshop_mode": "proof", "workshop_dir": root}
    writer = {"file": "witness.txt", "text": "synthetic"}
    event = {"hook_event_name": "pre_tool_call", "tool_name": "workshop_write",
             "extra": context, "tool_input": writer}
    invalid = (2, {"action": "block", "message": "invalid workshop input"})
    permit = (0, {"action": "modify", "args": {"permit": nonce}})
    refused = (0, {"action": "block", "message": "workshop-denied-" + call})
    count = 0

    def check(request, expected, settings=task, app=True):
        nonlocal count
        count += 1
        raw = request if isinstance(request, str) else json.dumps(request)
        if run(settings, raw, app) != expected:
            raise ValueError(f"Windows policy case {count} failed")

    check(event, permit)
    check(dict(event, extra=dict(context, tool_call_id="96" * 24, workshop_nonce="bc" * 24)),
          (0, {"action": "modify", "args": {"permit": "bc" * 24}}))
    check(dict(event, tool_input=dict(writer, file="../outside")), refused)
    check(dict(event, tool_input=dict(writer, permit="forged")), refused)
    check(dict(event, extra=dict(context, workshop_mode="unknown")), refused)
    check("{", invalid)
    check(event, invalid, app=False)
    check(dict(event, hook_event_name="post_tool_call"), invalid)
    check(dict(event, extra={}), invalid)
    for key in context:
        check(dict(event, extra={k: v for k, v in context.items() if k != key}), invalid)
    for field in ({"tool_call_id": call[:-1]}, {"workshop_nonce": "z" * 48}):
        check(dict(event, extra=context | field), invalid)
    for settings in (None, {}, dict(task, approved=False), dict(task, approved=1),
                     dict(task, id="other"), dict(task, revision="0"), dict(task, files=[])):
        check(event, invalid, settings=settings)

    # Commands and paths below are JSON data. Never dispatch them.
    read = {"path": root + "/witness.txt"}
    edit = dict(read, old_string="before", new_string="after")
    terminal = {"command": "whoami.exe", "timeout": 30, "workdir": root}
    for tool, args, mode, allowed in [
        ("read_file", read, "proof", True),
        ("patch", edit, "proof", True),
        ("read_file", {"path": root + "/owned.txt"}, "diagnostic", True),
        ("patch", dict(edit, path=root + "/owned.txt"), "diagnostic", True),
        ("terminal", terminal, "diagnostic", True),
        ("terminal", terminal, "proof", False),
        ("terminal", dict(terminal, command="where.exe whoami.exe"), "diagnostic", False),
        ("terminal", dict(terminal, timeout=30.0), "diagnostic", False),
        ("read_file", {"path": root + "/../private.txt"}, "diagnostic", False),
        ("read_file", {"path": root + "/NUL.txt"}, "diagnostic", False),
        ("read_file", {"path": root + "/other.txt"}, "diagnostic", False),
        ("patch", dict(edit, path=root + "/other.txt"), "diagnostic", False),
        ("patch", dict(edit, replace_all=True), "proof", False),
        ("patch", dict(edit, path=root + "/other.txt"), "proof", False),
        ("execute_code", {}, "diagnostic", False),
        ("search_files", {}, "diagnostic", False),
    ]:
        block = (0, {"action": "block", "message": f"workshop policy refused {tool} {call}"})
        check(dict(event, tool_name=tool, tool_input=args, extra=dict(context, workshop_mode=mode)),
              permit if allowed else block)
    return count


def interpreter(cache):
    # Use only a normal preinstalled x64 Python 3.14. Never invoke an installer.
    paths = [p for p in (cache / "Python").glob("3.14.*/x64/python.exe")
             if re.fullmatch(r"3\.14\.\d+", p.parents[1].name) and p.is_file()]
    if not paths:
        raise SystemExit("Missing cached Windows Python 3.14")
    return max(paths, key=lambda p: int(p.parents[1].name.split(".")[-1]))


@contextmanager
def fixture(parent, name, contents):
    # Inherit the runner scratch directory's ACL. Remove only our own synthetic file.
    folder = Path(parent) / ("policy-" + uuid4().hex)
    folder.mkdir()
    path = folder / name
    try:
        if contents is not None:
            path.write_bytes(contents)
        yield folder
    finally:
        if contents is not None:
            path.unlink(missing_ok=True)
        folder.rmdir()


def exercise(source, python, scratch):
    with fixture(scratch, "policy.py", source) as target:
        env = {"SystemRoot": os.environ["SystemRoot"], "ProgramFiles": str(target / "Programs"),
               "TMP": str(target), "TEMP": str(target)}
        subprocess.run([python, "-I", "-S", "-B", "-c",
                        "import os, sys; sys.exit(0 if sys.version_info[:2] == (3, 14) "
                        "and os.path.isreserved('NUL.txt') else 1)"],
                       env=env, cwd=target, check=True, timeout=5, capture_output=True)

        def run(task, payload, app):
            # Each call has its own app directory. A missing task must stay missing.
            contents = json.dumps(task).encode() if task is not None else None
            with fixture(target, "task.json", contents) as controls:
                command = [python, "-I", "-S", "-B", "policy.py"]
                if app:
                    command.append(controls)
                result = subprocess.run(command, input=payload.encode(), capture_output=True,
                                        env=env, cwd=target, timeout=5)
                if result.stderr:
                    raise ValueError("Unexpected policy diagnostic")
                return result.returncode, json.loads(result.stdout)

        return probe(run)


def main():
    if os.name != "nt" or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted":
        raise SystemExit("Hosted Windows required")

    def git(*args):
        return subprocess.run(["git", "--no-optional-locks", "-C", "candidate", *args],
                              check=True, capture_output=True, timeout=20).stdout

    if git("rev-parse", "HEAD").decode().strip() != os.environ["GITHUB_SHA"]:
        raise SystemExit("Unexpected merge")
    source = git("cat-file", "blob", "HEAD:policy.py")
    count = exercise(source, interpreter(Path(os.environ["RUNNER_TOOL_CACHE"])), os.environ["RUNNER_TEMP"])
    print(f"Windows policy passed {count} synthetic cases. Native worker proof remains separate.")


if __name__ == "__main__":
    main()
