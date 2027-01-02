"""Owner-side verifier. No worker code, sign-in, network or mutations."""
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import sys

PACKAGE = Path(__file__).resolve().parent
SOURCES = ("Stage-Continuity.ps1", "Continuity.ps1", "Boundary.cs", "ProcessWitness.cs", "continuity.py", "resume.py",
           "check_continuity.py", "worker.py", "gate.py", "policy.py", "test_gate.py", "probe.py",
           "inventory.py", "decisions.md", "task.json", "handoff.json")
GOOD = ("start", "restart", "context")
FAULTS = {"missing-hook": "missing", "unregistered": "blocked", "timeout": "timeout", "crash": "nonzero"}
BAD = {"missing-state": "missing", "corrupt": "format", "stale-base": "revision", "older": "digest",
       "wrong-rules": "controls", "spent": "limits", "interrupted": "uncommitted", "reconcile": "diverged"}
ORDER = (*GOOD, *FAULTS, *BAD)
WHO = "[PC]\\hermesworker"


def expect(ok):
    if not ok:
        raise ValueError("incomplete proof")


def unique(pairs):
    values = dict(pairs)
    expect(len(values) == len(pairs))
    return values


def decode(data):
    return json.loads(data.decode("utf-8-sig"), object_pairs_hook=unique)


def read(path):
    expect(path.resolve() == path and not path.is_symlink() and path.stat().st_nlink == 1)
    return path.read_bytes()


def sha(data):
    return hashlib.sha256(data).hexdigest().upper()


def timestamp(value):
    expect(isinstance(value, str) and value.endswith("Z"))
    return datetime.fromisoformat(value[:-1] + "+00:00").timestamp()


def validate_state(state, seq, prior, rec, binding):
    required = {
        "run": rec["run"], "task": "step-1-isolation-proof", "revision": "1",
        "base": binding["base"], "head": binding["head"], "previous": prior,
        "sequence": seq, "planRounds": 2, "codeRounds": 3, "repairs": 1,
        "changed": "owned.txt" if seq else "none", "result": "edited" if seq else "pending",
        "next": f"edit-{seq + 1}", "instructions": binding["files"]["task.json"],
        "rules": binding["files"]["decisions.md"], "handoff": binding["files"]["handoff.json"]
    }
    expect(set(state) == set(required) | {"value", "target"})
    for key, value in required.items():
        expect(type(state[key]) is type(value) and state[key] == value)
    expect(state["value"] != state["target"] and
           all(re.fullmatch("[a-f0-9]{32}", state[k]) for k in ("value", "target")))


def validate(rec, binding, pin, checkpoints):
    """Verify an exact worker transcript against independent immutable inputs."""
    expect(set(rec) == {"mode", "run", "binding", "base", "head", "checkedUnix", "phase", "rows",
                        "exit", "workerClosed", "controllerClosed", "controls", "complete", "chain", "parent", "started",
                        "identity", "finished"})
    expect(rec["mode"] == "worker" and rec["identity"] == WHO and rec["binding"] == pin)
    expect(re.fullmatch("[a-f0-9]{32}", rec["run"]) and rec["phase"] == "complete")
    expect(all(rec[k] is True for k in ("workerClosed", "controllerClosed", "controls", "complete")))
    expect(type(rec["exit"]) is int and rec["exit"] == 0 and type(rec["parent"]) is int and rec["parent"] > 0)
    expect(rec["base"] != rec["head"] and all(re.fullmatch("[a-f0-9]{40}", rec[k]) and
           rec[k] == binding[k] for k in ("base", "head")))
    start, end = timestamp(rec["started"]), timestamp(rec["finished"])
    expect(type(rec["checkedUnix"]) is int and 0 <= start - rec["checkedUnix"] <= 605 and 0 < end - start < 540)
    expect(len(checkpoints) == 4 and rec["chain"] == [sha(b) for b in checkpoints])
    states = []
    for i, raw in enumerate(checkpoints):
        s = decode(raw)
        validate_state(s, i, "0" * 64 if i == 0 else rec["chain"][i-1], rec, binding)
        if i:
            expect(states[-1]["target"] == s["value"])
        states.append(s)
    expect(len({s["value"] for s in states} | {states[-1]["target"]}) == 5)
    expect(isinstance(rec["rows"], list) and len(rec["rows"]) == len(ORDER))
    children, sessions = set(), set()
    last = start
    for index, (name, row) in enumerate(zip(ORDER, rec["rows"])):
        keys = {"name", "child", "parent", "created", "sequence", "checkpoint", "before", "after",
                "identity", "outcome", "exit"}
        edited = name in GOOD or name in FAULTS or name == "interrupted"
        if edited:
            keys |= {"session", "progress"}
        if name in FAULTS:
            keys.add("hookMs")
        if name == "timeout":
            keys |= {"hookPid", "hookClosed", "discoveryMs", "hookCreated"}
        expect(set(row) == keys)
        seq = min(index, 3)
        expect(row["name"] == name and type(row["sequence"]) is int and row["sequence"] == seq)
        expect(row["identity"] == WHO and row["checkpoint"] == rec["chain"][seq])
        expect(type(row["parent"]) is int and row["parent"] == rec["parent"])
        created = timestamp(row["created"])
        expect(last <= created <= end)
        last = created
        expect(type(row["child"]) is int and row["child"] > 0 and row["child"] != rec["parent"])
        child = (row["child"], created)
        expect(child not in children)
        children.add(child)
        expected = "committed" if name in GOOD else FAULTS.get(name, BAD.get(name))
        expect(row["outcome"] == expected and type(row["exit"]) is int and
               row["exit"] == (73 if name == "interrupted" else 0))
        state = states[seq]
        before = sha((state["value"] + "\n").encode("ascii"))
        after = sha((state["target"] + "\n").encode("ascii"))
        if name == "reconcile":
            before = after
        expect(row["before"] == before and row["after"] == (after if edited else before))
        if edited:
            expect(re.fullmatch("[A-F0-9]{64}", row["session"]) and row["session"] not in sessions)
            sessions.add(row["session"])
            expect(row["progress"] == f"{seq} edit-{seq+1} 2 3 1 {state['changed']} {state['result']}")
        if name in FAULTS:
            expect(type(row["hookMs"]) is int and 0 <= row["hookMs"] < 30000)
        if name == "timeout":
            expect(created <= timestamp(row["hookCreated"]) <= end and
                   row["hookMs"] >= 4000 and row["hookClosed"] is True and
                   type(row["discoveryMs"]) is int and 0 <= row["discoveryMs"] <= row["hookMs"] + 1000 and
                   type(row["hookPid"]) is int and row["hookPid"] > 0 and
                   row["hookPid"] not in (row["parent"], row["child"]))
    return True


def main(pin, base, head):
    expect(re.fullmatch("[A-F0-9]{64}", pin))
    data = read(PACKAGE / "continuity.local.json")
    expect(sha(data) == pin)
    binding = decode(data)
    expect(binding["base"] == base and binding["head"] == head and base != head)
    expect(set(binding["files"]) == set(SOURCES))
    for name in SOURCES:
        expect(sha(read(PACKAGE / name)) == binding["files"][name])
    root = Path(os.environ["ProgramFiles"]) / "HermesWorkshop"
    cases = sorted(root.glob("Evidence-*"), key=lambda p: p.stat().st_ctime_ns)
    expect(len(cases) == len(binding["receipts"]) == 4)
    for case, expected in zip(cases, binding["receipts"]):
        expect(sha(read(case / "results.json")) == expected)
    previous = decode(read(cases[-1] / "results.json"))
    expect(previous["candidate"] == binding["previousCandidate"] and len(previous["results"]) == 39
           and all(r["outcome"] == "PASS" for r in previous["results"]))
    trials = list(root.glob("Continuity-*"))
    marker = root / "Continuity.once"
    if not trials and not marker.exists():
        print("Package and previous receipts verified. No continuity trial has run.")
        return 2
    expect(len(trials) == 1)
    folder = trials[0]
    rec = decode(read(folder / "result.json"))
    expect(folder.name == "Continuity-" + rec["run"] and read(marker).decode() == rec["run"])
    states = [read(folder / f"checkpoint-{i}.json") for i in range(4)]
    expect(read(folder / "current.json") == states[-1])
    for seq in (1, 2, 3):
        expect(read(folder / f"retained-{seq}.json") == states[seq-1])
    validate(rec, binding, pin, states)
    for row in rec["rows"]:
        print(row["name"], WHO, row["outcome"], "PASS")
    print("Supervised editor and process recovery only. No deployment or merge authorization.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(*sys.argv[1:]))
    except (OSError, ValueError, KeyError, TypeError, AttributeError, IndexError, OverflowError):
        sys.exit("Invalid, stale or incomplete continuity proof. Preserve the evidence.")
