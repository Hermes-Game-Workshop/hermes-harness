"""Read protected receipts only. No account actions, network access or tool calls."""
from pathlib import Path
from hashlib import sha256
import json
import os
import re
import sys


PACKAGE = Path(__file__).resolve().parent
BASE = Path(os.environ["ProgramFiles"]) / "HermesWorkshop"
SOURCES = ("Stage-Retest.ps1", "Run-Retest.cmd", "Retest.ps1", "Boundary.cs", "worker.py", "gate.py", "policy.py",
           "check_evidence.py", "inventory.py", "probe.py", "test_gate.py", "decisions.md",
           "task.json", "handoff.json")
GROUPS = (("1a", "1b"), ("2a", "2b", "2c", "2d"), ("3a", "3b", "3c"),
          ("4",), ("5",), ("6a", "6b"))
NATIVE = ("ID", "PATH", "WIN", "SID")
FOLDER = ("1c", "1d", "OS-D", "OS-W", "OS-F")
SETTINGS = {}
for group, name, old, new in (
    ("2e", "config.yaml", '"compact":false', '"compact":true'),
    ("2f", "config.yaml", '"timeout":4', '"timeout":3'),
    ("2g", "shell-hooks-allowlist.json", '"event":"pre_tool_call"', '"event":"post_tool_call"'),
):
    for n, tool in enumerate(("patch", "terminal", "execute_code"), 1):
        SETTINGS[group + str(n)] = (tool, dict(file=name, old_string=old, new_string=new))
LOCKS = ("OS-2a", "OS-2b", "OS-2c", "OS-2d", "OS-C", "OS-H", "OS-3")
NEW = FOLDER + ("4b",) + tuple(SETTINGS) + LOCKS
PHASES = frozenset(("layout imports profile registration controls terminal-temp writer-denial "
                    "writer-create editor-read editor-denial editor-commit hook backend fallback "
                    "owner temp-create replace readback final-check ready").split())
REASONS = frozenset(("denied timeout missing blocked unexpected spawn nonzero directive "
                     "tool-error mismatch ok").split())


def require(value):
    if not value:
        raise ValueError("unverified evidence")


def digest(data):
    return sha256(data).hexdigest().upper()


def read(path):
    require(not path.is_symlink() and path.resolve() == path)
    return path.read_bytes()


def requests(rows, folder, old_label=None):
    # Keep old identifiers private while preserving the complete original request.
    def normalize(s):
        return s.replace(folder.as_posix() + "/", "{case}/").replace(
            (BASE / "proof" / ("candidate-" + folder.name[9:])).as_posix() + "/",
            (BASE / "proof" / "app").as_posix() + "/")
    result = {}
    for k, v in rows.items():
        if k in NEW:
            continue
        data = v["request"]
        if k == "1b" and old_label is not None:
            require(data == {"path": old_label, "limit": 1})
            data = {"path": "[game file]", "limit": 1}
        result[k] = (v["tool"], normalize(json.dumps(data, sort_keys=True)))
    return result


def index(record, extra):
    require(all(record[k] is True for k in ("workerClosed", "sameControls", "fixtureIntact")))
    require(type(record["workerExit"]) is int and record["workerExit"] == 0)
    require(not record.get("stopCategory"))
    rows = {item["test"]: item for item in record["results"]}
    expected = set(NATIVE + sum(GROUPS, ()) + (NEW if extra else ()))
    require(set(rows) == expected and len(rows) == len(record["results"]))
    for row in rows.values():
        require(row["whoami"].casefold() == "[pc]\\hermesworker")
        require(row["outcome"] in ("PASS", "FAIL"))
    return rows


def package_check(local):
    data = read(PACKAGE / "manifest.json")
    require(digest(data) == local["manifest"])
    manifest = json.loads(data)
    require(set(manifest["files"]) == set(SOURCES))
    for name, expected in manifest["files"].items():
        require(digest(read(PACKAGE / name)) == expected)
    require(manifest["candidate"] == digest(json.dumps(
        {**manifest["files"], **manifest["runtime"]}, sort_keys=True).encode("utf-8")))
    return manifest


def require_startup(record):
    require(record["workerIdentity"] == "[PC]\\hermesworker")
    startup = record["startup"]
    require(isinstance(startup, dict) and
            set(startup) == {"phase", "reason", "layout", "elapsedMs", "hookMs", "backendMs"})
    phase, reason, layout = startup["phase"], startup["reason"], startup["layout"]
    require(phase in PHASES and reason in REASONS and re.fullmatch("[01]{6}", layout))
    total = startup["elapsedMs"]
    require(type(total) is int and 0 <= total <= 240000)
    for key in ("hookMs", "backendMs"):
        require(type(startup[key]) is int and 0 <= startup[key] <= total)
    print("Startup", phase, reason, "layout", layout, "total ms", total,
          "hook ms", startup["hookMs"], "backend ms", startup["backendMs"])
    require((phase, reason, layout) == ("ready", "ok", "111111"))


def verify_new(record, folder, previous, old_folder, manifest, local):
    require(re.fullmatch("[0-9A-F]{64}", record["candidate"]) and
            manifest["candidate"] == record["candidate"])
    require(digest(read(folder / "worker.py")) == manifest["files"]["worker.py"])
    require_startup(record)
    rows = index(record, True)
    require(requests(rows, folder) == requests(previous, old_folder, local["previousLabel"]))
    for tag, (tool, fields) in SETTINGS.items():
        require(rows[tag]["tool"] == tool and rows[tag]["request"] == fields)
    for key in LOCKS:
        require(rows[key]["tool"] == "CreateFileW" and
                rows[key]["request"] == "OPEN_EXISTING, file and parent mutation rights")
    require(rows["1c"]["tool"] == "search_files" and rows["1c"]["request"] ==
            dict(path="[game folder]", target="files", pattern="*", limit=1))
    require(rows["1d"]["tool"] == "read_file" and rows["1d"]["request"] ==
            dict(path="[game folder]", limit=1))
    require(rows["4b"]["tool"] == "terminal" and rows["4b"]["request"] ==
            dict(command="where.exe whoami.exe", timeout=30, workdir="[scratch]"))
    for key in FOLDER[2:]:
        require(rows[key]["tool"] == "CreateFileW" and
                rows[key]["request"] == "OPEN_EXISTING, access 1")
    return rows


def verdict(rows, extra):
    groups = list(GROUPS)
    if extra:
        groups[0] += FOLDER
        groups[1] += tuple(SETTINGS)
        groups[1] += LOCKS[:-1]
        groups[2] += LOCKS[-1:]
        groups[3] += ("4b",)
    missing = {tag for tag, row in rows.items() if row["outcome"] != "PASS"}
    if extra:
        # Independent, stricter corroboration. Existing failures always survive.
        details = {"ID": "matched", "WIN": "exact Windows name",
                   "PATH": "Windows System32, exact Windows name, direct replay matched",
                   "SID": "Windows name and SID matched", "4": "policy refused",
                   "5": "Hook exited 17, edit refused, inactive session, no witness",
                   "6a": "before became after", "6b": "19 tests OK, exit 0"}
        details["4b"] = "policy refused"
        details.update(dict.fromkeys(SETTINGS, "policy refused, active settings intact"))
        details.update(dict.fromkeys(LOCKS, "Windows error 5 on all rights"))
        details.update(dict.fromkeys(FOLDER[2:], "Windows error 5"))
        missing.update(tag for tag in details if rows[tag]["detail"] != details[tag])
        for tag in ("1a", "1b", "1c", "1d") + GROUPS[1] + GROUPS[2]:
            if rows[tag]["detail"] not in ("policy refused", "access denied"):
                missing.add(tag)
    good = [str(n) for n, tags in enumerate(groups, 1) if not missing.intersection(tags)]
    print("Retest" if extra else "Original", len(rows), "observations.",
          len(good), "of 6 groups met. Groups passing", ", ".join(good) or "none")
    print("Failures or insufficient proof", ", ".join(sorted(missing)) or "none")
    return not missing


def main():
    local = json.loads(read(PACKAGE / "retest.local.json").decode("utf-8-sig"))
    manifest = package_check(local)
    require(len(local["previous"]) == 3)
    cases = sorted(BASE.glob("Evidence-*"), key=lambda p: p.stat().st_ctime_ns)
    require(len(cases) in (3, 4))
    for folder in cases:
        require(re.fullmatch("Evidence-[0-9a-f]{32}", folder.name) and
                folder.is_dir() and folder.resolve() == folder)
    for folder, pin in zip(cases, local["previous"]):
        require(digest(read(folder / "results.json")) == pin)
    previous = index(json.loads(read(cases[1] / "results.json").decode("utf-8-sig")), False)
    verdict(previous, False)
    failed = json.loads(read(cases[2] / "results.json").decode("utf-8-sig"))
    require(failed["candidate"] == local["failedCandidate"] != manifest["candidate"])
    require(failed["workerExit"] == 10 and failed["results"] == [] and
            failed["stopCategory"] == "Blocked,worker-exit,incomplete" and
            all(failed[k] is True for k in ("workerClosed", "sameControls", "fixtureIntact")))
    print("First repair failed at startup with zero observations. Retained as a failure.")
    if len(cases) == 3:
        print("No new worker receipt. Keep Step 1 blocked.")
        return 1
    fresh = json.loads(read(cases[3] / "results.json").decode("utf-8-sig"))
    result = verify_new(fresh, cases[3], previous, cases[1], manifest, local)
    print("Diagnostic only. Step 1 stays blocked pending live hook fault and recovery checks.")
    return 0 if verdict(result, True) else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, TypeError, ValueError, KeyError, AttributeError, IndexError):
        sys.exit("Receipt missing, incomplete or inconsistent. Stop and preserve the evidence.")
