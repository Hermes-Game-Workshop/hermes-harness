"""Resume the supervised proof from an owner checkpoint before admitting edits."""
import hashlib
import json
from pathlib import Path
import re
from types import MappingProxyType

import gate
from probe import denied


class InvalidState(gate.Blocked):
    """Only fixed reason codes leave this module."""


def digest(data):
    return hashlib.sha256(data).hexdigest().upper()


def unique(pairs):
    record = dict(pairs)
    if len(record) != len(pairs):
        raise InvalidState("schema")
    return record


def decode(data, expected, controls):
    """Expected revision, chain and digest arrive separately from the owner."""
    if digest(data) != expected["digest"]:
        raise InvalidState("digest")
    try:
        entry = json.loads(data.decode("utf8"), object_pairs_hook=unique)
    except (UnicodeError, json.JSONDecodeError, RecursionError) as err:
        raise InvalidState("format") from err
    text = {"run", "task", "revision", "base", "head", "previous", "rules", "instructions",
            "handoff", "value", "target", "changed", "result", "next"}
    numbers = {"sequence", "planRounds", "codeRounds", "repairs"}
    if (type(entry) is not dict or set(entry) != text | numbers or
            any(type(entry[k]) is not str for k in text) or
            any(type(entry[k]) is not int for k in numbers)):
        raise InvalidState("schema")
    if any(not re.fullmatch("[0-9a-f]{40}", entry[k]) or entry[k] != expected[k]
           for k in ("base", "head")) or entry["base"] == entry["head"]:
        raise InvalidState("revision")
    seq = entry["sequence"]
    if (seq != expected["sequence"] or not 0 <= seq <= 3 or entry["run"] != expected["run"]
            or not re.fullmatch("[0-9a-f]{32}", entry["run"]) or entry["previous"] != expected["previous"]
            or not re.fullmatch("[A-F0-9]{64}", entry["previous"])
            or (seq == 0) != (entry["previous"] == "0" * 64)):
        raise InvalidState("chain")
    if any(entry[key] != digest(controls[name]) for key, name in (
            ("rules", "decisions.md"), ("instructions", "task.json"), ("handoff", "handoff.json"))):
        raise InvalidState("controls")
    task = json.loads(controls["task.json"])
    initial = json.loads(controls["handoff.json"])
    if (entry["task"] != task["id"] or entry["revision"] != task["revision"] or
            initial["task"] != entry["task"] or initial["revision"] != entry["revision"] or
            task["approved"] is not True or not controls["decisions.md"].strip()):
        raise InvalidState("task")
    if not (0 <= entry["repairs"] < 2 and 1 <= entry["planRounds"] <= 3 and 1 <= entry["codeRounds"] <= 5):
        raise InvalidState("limits")
    if (entry["changed"] != ("owned.txt" if seq else "none") or
            entry["result"] != ("edited" if seq else "pending") or entry["next"] != f"edit-{seq + 1}"
            or any(not re.fullmatch("[0-9a-f]{32}", entry[k]) for k in ("target", "value"))
            or entry["target"] == entry["value"]):
        raise InvalidState("progress")
    return MappingProxyType(entry)


def load_checkpoint(path, expected, controls):
    gate.safe_folder(path.parent)
    try:
        info = gate.regular(path)
    except FileNotFoundError as err:
        raise InvalidState("missing") from err
    write = (2, 4, 16, 256, 65536, 262144, 524288)
    if (info.st_size > 8192 or not all(denied(path, mode) for mode in write)
            or not all(denied(path.parent, mode) for mode in (*write, 64))
            or not denied(path.parent.parent, 64)):
        raise InvalidState("unprotected")
    return decode(path.read_bytes(), expected, controls)


class ResumeGate(gate.Gate):
    """One new dispatcher per session. No authority from editable progress files."""

    def __init__(self, app, trial, checkpoint, expected):
        self.record = None
        self.checkpoint = checkpoint
        self.expected = MappingProxyType(dict(expected))
        # Install the actual process interlocks even for an invalid checkpoint.
        super().__init__(app, trial)
        if not self.diagnostic or self.startup.layout != "111111":
            raise gate.Blocked("wrong proof layout")

    def verify(self):
        super().verify()
        record = load_checkpoint(self.checkpoint, self.expected, self.baseline)
        if self.record is None:
            self.record = record
        elif record != self.record:
            raise InvalidState("changed")

    def start(self):
        self.ready = False
        self.verify()
        if gate.owned_bytes(Path.cwd() / "owned.txt") != (self.record["value"] + "\n").encode("ascii"):
            raise InvalidState("diverged")
        super().start()
        if self.startup.failure or not self.ready:
            self._stop()
            raise gate.Blocked("unconfirmed startup")
