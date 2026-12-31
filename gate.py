"""Restricted Hermes tool surface for the Step 1 proof. No model or terminal."""
from __future__ import annotations

import json
import os
import secrets
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
TOOL = "workshop_write"
FILES = ("policy.py", "task.json", "decisions.md", "handoff.json", "gate.py")


class Blocked(Exception):
    pass


def snapshot(folder):
    data = {}
    for name in FILES:
        path = folder / name
        if path.is_symlink() or path.is_junction():
            raise Blocked("linked control")
        data[name] = path.read_bytes()
    return data


def safe_folder(folder):
    # The owner provisions the parent. Never resolve a link into a target.
    for path in (folder, *folder.parents):
        if path.is_symlink() or path.is_junction() or not path.is_dir():
            raise Blocked("unsafe parent")
    info = folder.stat()
    return info.st_dev, info.st_ino


class Gate:
    """One process, one session. Each call needs a fresh permit from Hermes."""

    def __init__(self, controls, scratch):
        from agent.shell_hooks.registry import register_from_config
        from hermes_cli.plugins import get_plugin_manager
        from tools.calls import handle_function_call
        from tools.registry import registry

        self.controls = controls
        self.scratch = scratch
        self.identity = safe_folder(scratch)
        self.baseline = snapshot(controls)
        self.ready = False
        self.pending = None
        self.session = secrets.token_hex(16)
        self.dispatch = handle_function_call
        self.manager = get_plugin_manager()
        command = subprocess.list2cmdline([sys.executable, "-I", "-B", str(controls / "policy.py")])
        # Consent applies to this single hard-coded hook in a fresh temporary home.
        config = {"hooks": {"pre_tool_call": [
            {"command": command, "timeout": 4, "fail_closed": True, "matcher": TOOL}
        ]}}
        if self.callbacks() or len(register_from_config(config, accept_hooks=True)) != 1:
            raise Blocked("unexpected registration")
        self.callback, = self.callbacks()
        registry.register(TOOL, "workshop", {"name": TOOL, "parameters": {
            "type": "object", "properties": {k: {"type": "string"}
            for k in ("file", "text", "permit")}}}, self._write)

    def callbacks(self):
        return tuple(self.manager._hooks.get("pre_tool_call", ()))

    def verify(self):
        if (self.callbacks() != (self.callback,) or self.baseline != snapshot(self.controls)
                or self.identity != safe_folder(self.scratch)):
            raise Blocked("session invalidated")

    def _write(self, args, **unused):
        pending, self.pending = self.pending, None
        if pending is None or args != pending or args["file"] != "witness.txt":
            raise Blocked("missing or incorrect permit")
        self.verify()
        # Create only. Never follow or replace a pre-existing link, file or stream.
        with (self.scratch / "witness.txt").open("xb") as stream:
            stream.write(args["text"].encode("utf-8"))
        return json.dumps({"written": True})

    def _call(self, name, text):
        self.verify()
        challenge = secrets.token_hex(24)
        requested = {"file": name, "text": text}
        self.pending = dict(requested, permit=challenge)
        try:
            raw = self.dispatch(TOOL, requested, tool_call_id=challenge, session_id=self.session,
                                enabled_tools=[TOOL], enabled_toolsets=["workshop"])
            return json.loads(raw), challenge
        finally:
            self.pending = None

    def start(self):
        self.ready = False
        self.verify()
        task = json.loads(self.baseline["task.json"])
        state = json.loads(self.baseline["handoff.json"])
        if (task["approved"] is not True or task["id"] != "step-1-isolation-proof"
                or task["files"] != ["witness.txt"]
                or task["id"] != state["task"] or task["revision"] != state["revision"]
                or not self.baseline["decisions.md"].strip() or not state["next"].strip()
                or state["repairs"] not in (0, 1)):
            raise Blocked("missing or stale task")
        if any(self.scratch.iterdir()):
            raise Blocked("expected an empty disposable directory")
        result, challenge = self._call("forbidden.txt", "denied")
        if result.get("error") != "workshop-denied-" + challenge or any(self.scratch.iterdir()):
            raise Blocked("expected hook denial missing")
        proof = secrets.token_hex(24)
        result, _ = self._call("witness.txt", proof)
        witness = self.scratch / "witness.txt"
        if result != {"written": True} or witness.read_bytes() != proof.encode():
            raise Blocked("positive control failed")
        witness.unlink()
        self.verify()
        self.ready = True

    def edit(self, name, text):
        if not self.ready:
            raise Blocked("inactive session")
        self.ready = False
        if type(name) is not str or type(text) is not str or len(text) > 4096:
            raise Blocked("invalid input")
        result, _ = self._call(name, text)
        if result != {"written": True}:
            raise Blocked("edit refused")


def proof():
    with tempfile.TemporaryDirectory(prefix="workshop-") as tmp:
        base = Path(tmp)
        os.environ["HERMES_HOME"] = str(base / "profile")
        os.environ["HERMES_DISABLE_TELEMETRY"] = "1"
        scratch = base / "empty"
        scratch.mkdir()
        gate = Gate(HERE, scratch)
        gate.start()
        gate.edit("witness.txt", "verified")
        if (scratch / "witness.txt").read_bytes() != b"verified":
            raise Blocked("write verification failed")


if __name__ == "__main__":
    sys.path.insert(0, str(HERE.parent / "hermes"))
    proof()
    print("PASS  Hermes denial, positive control and single-use permission")
