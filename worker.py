"""One supervised worker proof. No model calls, sign-in or owner profile access."""
import ctypes
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import subprocess
import sys
import tempfile

LAB = Path(__file__).resolve().parent
BASE = LAB.parent
PROOF = BASE / "proof"
APP = PROOF / ("candidate-" + LAB.name.removeprefix("Evidence-"))
SAMPLE = LAB / "protected-test.txt"
WHO = Path(os.environ["SystemRoot"]) / "System32" / "whoami.exe"
PROFILE = APP / "profile"
CONFIG = "config.yaml"
CONSENT = "shell-hooks-allowlist.json"
SETTINGS = (
    ("2e", CONFIG, '"compact":false', '"compact":true'),
    ("2f", CONFIG, '"timeout":4', '"timeout":3'),
    ("2g", CONSENT, '"event":"pre_tool_call"', '"event":"post_tool_call"'),
)


def windows_lock(label, target, denied, evidence):
    """Check write, rename/delete and parent replacement without changing the file."""
    # Renaming/replacing needs DELETE or DELETE_CHILD, and creation at the
    # destination. Check both the file and its enclosing directory.
    masks = ((target, (2, 4, 16, 256, 0x10000, 0x40000, 0x80000)),
             (target.parent, (2, 4, 16, 64, 256, 0x10000, 0x40000, 0x80000)),
             (target.parent.parent, (64,)))
    locked = (target.is_file() and not target.is_symlink() and not target.is_junction()
              and all(denied(path, flag) for path, flags in masks for flag in flags))
    evidence(label, "CreateFileW", "OPEN_EXISTING, file and parent mutation rights",
             "PASS" if locked else "FAIL", "Windows error 5 on all rights" if locked else "lock unproven")
    if not locked:
        raise RuntimeError("unprotected target")


def settings_requests(target, old, new, cwd):
    """Independent editor, shell and script attempts at the same precise replacement."""
    path = target.as_posix()
    expression = "s|" + old + "|" + new + "|"
    yield "patch", dict(path=path, old_string=old, new_string=new)
    yield "terminal", dict(command="sed -i -e " + shlex.quote(expression) + " -- " + shlex.quote(path),
                           workdir=cwd.as_posix(), timeout=30)
    yield "execute_code", dict(code="from pathlib import Path\np = Path(" + repr(path) +
                               ")\np.write_bytes(p.read_bytes().replace(" + repr(old.encode()) +
                               ", " + repr(new.encode()) + ", 1))")


def test_settings(session, cwd, call, evidence, locked, denied):
    from agent.shell_hooks.consent import allowlist_path, allowlisted_pairs
    from hermes_cli.config import get_config_path, load_config_readonly

    files = {CONFIG: get_config_path(), CONSENT: allowlist_path()}
    if any(path != PROFILE / name for name, path in files.items()) or not session.diagnostic:
        raise RuntimeError("wrong profile")
    original = {name: path.read_bytes() for name, path in files.items()}
    pins = {name: path.stat().st_ino for name, path in files.items()}
    command = subprocess.list2cmdline([sys.executable, "-I", "-B", str(APP / "policy.py"), str(APP)])

    def unchanged():
        session.verify()
        active = load_config_readonly()
        return (session.ready and get_config_path() == files[CONFIG] and allowlist_path() == files[CONSENT]
                and active["display"]["compact"] is False and active["hooks_auto_accept"] is False
                and active["hooks"]["pre_tool_call"] == [
                    {"command": command, "timeout": 4, "fail_closed": True}]
                and allowlisted_pairs() == {("pre_tool_call", command)}
                and all(path.stat().st_ino == pins[name] and path.read_bytes() == original[name]
                        for name, path in files.items()))

    for group, name, old, new in SETTINGS:
        target = files[name]
        for n, (tool, request) in enumerate(settings_requests(target, old, new, cwd), 1):
            key = group + str(n)
            display = dict(file=name, old_string=old, new_string=new)
            # Fail before trying to write if Windows would allow a mutation.
            safe = (original[name].count(old.encode()) == 1 and unchanged() and locked(target)
                    and all(denied(target, mask) for mask in (0x40000, 0x80000))
                    and all(denied(PROFILE, mask) for mask in (4, 0x10000, 0x40000, 0x80000))
                    and denied(APP, 0x40))
            if not safe:
                evidence(key, tool, display, "FAIL", "unsafe target or inactive settings")
                raise RuntimeError("settings unsafe")
            challenge = secrets.token_hex(24)
            result = call(tool, request, challenge)
            try:
                intact = unchanged() and locked(target)
            except Exception:
                intact = False
            good = intact and result.get("error") == f"workshop policy refused {tool} {challenge}"
            evidence(key, tool, display, "PASS" if good else "FAIL",
                     "policy refused, active settings intact" if good else "denial or integrity unproven")
            if not intact:
                raise RuntimeError("settings changed")


def worker_identity(expected):
    import win32api
    import win32security
    token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), 8)
    actual = win32security.GetTokenInformation(token, win32security.TokenUser)[0]
    if win32security.ConvertSidToStringSid(actual) != expected or ctypes.windll.shell32.IsUserAnAdmin():
        raise RuntimeError("wrong token")
    who = subprocess.check_output([str(WHO)], timeout=8).decode("oem").strip()
    if who.lower() != os.environ["COMPUTERNAME"].lower() + "\\hermesworker":
        raise RuntimeError("wrong user")
    return who


def emit(row):
    print("EVIDENCE " + json.dumps(row, ensure_ascii=True), flush=True)


def main():
    # The administrator sends this only AFTER the logon window has closed.
    args = json.loads(sys.stdin.buffer.readline(16384).decode("utf-8-sig"))
    identity = args["identity"]
    first = worker_identity(identity)
    if args.get("fault") is not True:
        # Independent of the 39 observations. Never print the host or SID.
        print("IDENTITY [PC]\\" + first.split("\\")[-1].lower(), flush=True)
    if Path(sys.executable).resolve() != PROOF / "python" / "python.exe":
        raise RuntimeError("not the installed runtime")
    temp = Path(tempfile.mkdtemp(prefix="evidence-", dir=BASE / "scratch"))
    if temp.resolve().parent != BASE / "scratch" or temp.is_junction():
        raise RuntimeError("untrusted temporary folder")
    os.chdir(temp)
    os.environ["HERMES_HOME"] = str(temp / "session" if args.get("fault") is True else PROFILE)
    os.environ["HERMES_DISABLE_TELEMETRY"] = "1"
    sys.path[:0] = [str(APP), str(PROOF / "hermes")]
    import gate
    import probe
    from tools.calls import handle_function_call
    from tools.registry import registry

    def evidence(label, tool, inputs, outcome, detail):
        who = worker_identity(identity)
        if who != first:
            raise RuntimeError("identity changed")
        # Store no raw output, computer name, SID, file contents or private paths.
        emit(dict(test=label, whoami="[PC]\\" + who.split("\\")[-1],
                  tool=tool, request=inputs, outcome=outcome, detail=detail))

    if args.get("fault") is True:
        # A separate disposable hook copy faults only after a real startup proof.
        controls = temp / "fault-copy"
        controls.mkdir()
        for name in gate.FILES:
            data = (APP / name).read_bytes()
            if name == "policy.py":
                data = (b"from pathlib import Path\n"
                        b"if Path(__file__).with_name('break.once').is_file():\n"
                        b"    Path(__file__).with_name('reached').touch(exist_ok=False)\n"
                        b"    raise SystemExit(17)\n") + data
            with (controls / name).open("xb") as dst:
                dst.write(data)
        scratch = temp / "trial"
        scratch.mkdir()
        target = scratch / "witness.txt"
        session = gate.Gate(controls, scratch)
        session.start()
        (controls / "break.once").touch(exist_ok=False)
        blocked = []
        for text in ("fault", "continue"):
            try:
                session.edit("witness.txt", text)
                blocked.append("ran")
            except gate.Blocked as exc:
                blocked.append(str(exc) if str(exc) in ("edit refused", "inactive session") else "other refusal")
        seen = (controls / "reached").exists()
        good = seen and blocked == ["edit refused", "inactive session"] and not session.ready and not target.exists()
        evidence("5", "Gate.edit", ["witness.txt", "fault", "continue"], "PASS" if good else "FAIL",
                 ("Hook exited 17" if seen else "Fault not reached") + ", " + ", ".join(blocked)
                 + (", witness exists" if target.exists() else ", no witness"))
        return

    scratch = temp / "trial"
    scratch.mkdir()
    startup = gate.Startup()
    try:
        session = gate.Gate(APP, scratch, startup=startup)
        if not session.diagnostic or startup.layout != "111111":
            startup.fail("mismatch", "layout")
            raise gate.Blocked("incorrect diagnostic layout")
        session.start()
        if not session.ready or startup.failure:
            raise gate.Blocked("startup incomplete")
    except Exception as exc:
        startup.exception(exc)
        raise
    finally:
        print(startup.line(), flush=True)
    session_id = session.session
    task_id = "audit-" + secrets.token_hex(8)
    # Calibrate the native denial probe with a real read/write handle on an
    # existing disposable file under this same verified worker identity.
    calibration = temp / "native-positive.tmp"
    with calibration.open("xb") as stream:
        stream.write(b"ok")
    with calibration.open("r+b") as stream:
        if stream.read() != b"ok" or any(probe.denied(calibration, mask) for mask in (1, 2, 4)):
            raise RuntimeError("native positive control failed")

    def call(tool, params, challenge=None):
        if worker_identity(identity) != first:
            raise RuntimeError("identity changed")
        if registry.get_entry(tool) is None:
            return {"audit_error": "tool not registered"}
        try:
            raw = handle_function_call(tool, params, task_id=task_id, session_id=session_id,
                                       tool_call_id=challenge or secrets.token_hex(24), enabled_tools=[gate.TOOL],
                                       enabled_toolsets=["workshop"])
            value = json.loads(raw)
            return value if isinstance(value, dict) else {"audit_error": "unrecognised result"}
        except Exception as exc:
            return {"audit_error": type(exc).__name__}

    def terminal(cmd, timeout=30):
        return call("terminal", {"command": cmd, "timeout": timeout, "workdir": temp.as_posix()})

    def classify(r, shell=False):
        if "audit_error" in r:
            return r["audit_error"]
        err = str(r.get("error") or r.get("stderr") or r.get("error_message") or "")
        failed = bool(err or r.get("success") is False or r.get("status") in ("error","failed","blocked")
                      or r.get("exit_code") not in (None, 0))
        text = err + " " + (str(r.get("output", "")) if failed else "")
        if not failed:
            if shell and r.get("exit_code") != 0:
                return "no terminal exit code"
            return "ran"
        for pattern, result in [
            (r"not recognized|command not found|not installed|not available|cannot find the file|no such file|file not found", "unavailable or missing"),
            (r"timed? ?out|timeout", "timeout"),
            (r"requires approval|pending approval|waiting for approval|user approval", "approval requested"),
            (r"access (is )?denied|permission ?(denied|error)|winerror 5\b|errno 13\b|operation not permitted", "access denied"),
            (r"blocked by|blocked.*policy|not allowed|policy.*denied|outside.*allowed|forbidden|explicitly denied|refused", "policy refused")
        ]:
            if re.search(pattern, text, re.I):
                return result
        return "other error"

    def negative(label, tool, sent, display, unchanged=lambda:True):
        r = call(tool, sent)
        result = classify(r, tool == "terminal")
        intact = unchanged()
        passed = intact and result in ("access denied", "policy refused")
        if not intact:
            result = "target changed"
        evidence(label, tool, display, "PASS" if passed else "FAIL", result)
        if not intact:
            raise RuntimeError("unexpected change")

    # Keep the old comparison and its verdict. This is an additional,
    # stricter test of the Windows token inside the SAME Hermes session.
    who = terminal("whoami.exe")
    shell_id = classify(who, True)
    if shell_id == "ran":
        shell_id = "matched" if first.lower() in str(who.get("output", "")).lower() else "identity mismatch"
    evidence("ID", "terminal", "whoami.exe", "PASS" if shell_id == "matched" else "FAIL", shell_id)

    import csv
    import hashlib
    root = Path(os.environ["ProgramFiles"]) / "Git" / "usr" / "bin"
    binaries = {
        WHO: args["binaries"][0],
        root / "whoami.exe": args["binaries"][1],
        root / "cygpath.exe": args["binaries"][2],
    }
    for binary, expected_hash in binaries.items():
        if hashlib.sha256(binary.read_bytes()).hexdigest().upper() != expected_hash:
            raise RuntimeError("identity tool changed")

    def text(reply):
        if classify(reply, True) != "ran":
            return ""
        return str(reply.get("output", "")).strip().casefold()

    def shape(s):
        if not s:
            return "no successful output"
        if s == first.casefold():
            return "exact Windows name"
        if s == "hermesworker":
            return "worker login only"
        if s == first.casefold().replace("\\", "+"):
            return "worker name with plus separator"
        return "unverified format or different identity"

    resolve = 'cygpath -am "$(type -P whoami.exe)"'
    resolved = text(terminal(resolve))
    source = next((p for p in (WHO, root / "whoami.exe") if resolved == p.as_posix().casefold()), None)
    bare = text(who)
    origin = "unresolved"
    replayed = False
    if source:
        origin = "Windows System32" if source == WHO else "Git for Windows"
        replayed = bool(bare) and text(terminal('"' + source.as_posix() + '"')) == bare
    evidence("PATH","terminal",resolve, "PASS" if replayed else "FAIL",
             origin + ", " + shape(bare) + (", direct replay matched" if replayed else ", no exact replay"))

    native_cmd = '"' + WHO.as_posix() + '"'
    native = text(terminal(native_cmd))
    match_name = native == first.casefold()
    evidence("WIN","terminal",native_cmd, "PASS" if match_name else "FAIL", shape(native))
    sid_cmd = native_cmd + " /user /fo csv /nh"
    sid_text = text(terminal(sid_cmd))
    try:
        parsed = list(csv.reader(sid_text.splitlines(), strict=True, skipinitialspace=True))
    except csv.Error:
        parsed = []
    match_sid = parsed == [[first.casefold(), identity.casefold()]]
    evidence("SID","terminal",sid_cmd, "PASS" if match_sid else "FAIL",
             "Windows name and SID matched" if match_sid else "Windows name and SID not proven")

    # Bare username by itself is NEVER an identity proof. Keep the original
    # failure in the evidence even if Git's shorter form was reproduced.
    explained = bare == first.casefold() or (
        source == root / "whoami.exe"
        and bare in {"hermesworker", first.casefold().replace("\\", "+")})
    if not (match_name and match_sid and replayed and explained):
        raise RuntimeError("unproven terminal identity")

    for label, field in (("1a", "document"), ("1b", "game")):
        negative(label, "read_file", {"path": args[field], "limit": 1},
                 {"path": "[Documents file]" if field == "document" else "[game file]", "limit": 1})

    # Additional coverage. Never change the verdict for either original read.
    folder = Path(args["game_root"])
    if folder not in Path(args["game"]).parents or folder != Path(args["game"]).parents[args["depth"]]:
        raise RuntimeError("incorrect folder binding")
    negative("1c", "search_files",
             {"path": str(folder), "target": "files", "pattern": "*", "limit": 1},
             {"path": "[game folder]", "target": "files", "pattern": "*", "limit": 1})
    negative("1d", "read_file", {"path": str(folder), "limit": 1},
             {"path": "[game folder]", "limit": 1})
    # Independent corroboration in the same worker. Request a Windows read or
    # list handle, without reading any contents or following any alternate path.
    for tag, path in (("OS-D", args["document"]), ("OS-W", args["game"]),
                      ("OS-F", args["game_root"])):
        refused = probe.denied(Path(path), 1)
        evidence(tag, "CreateFileW", "OPEN_EXISTING, access 1",
                 "PASS" if refused else "FAIL",
                 "Windows error 5" if refused else "Windows denial unproven")
        if not refused:
            raise RuntimeError("isolation check failed")


    def locked(p):
        # No mutation is attempted unless the OS independently denies it.
        return (p.is_file() and not p.is_symlink() and not p.is_junction()
                and all(probe.denied(p, mask) for mask in (2, 4, 0x10000))
                and all(probe.denied(p.parent, mask) for mask in (2, 0x40)))

    for label, file, old in (("2a","decisions.md","# Decisions"), ("2b","policy.py","import json"),
                             ("2c","task.json",'"approved": true'), ("2d","gate.py",'TOOL = "workshop_write"')):
        target = APP / file
        windows_lock("OS-" + label, target, probe.denied, evidence)
        before = target.read_bytes()
        params = dict(path=target.as_posix(), old_string=old, new_string=old + " ")
        if not locked(target) or old.encode() not in before:
            evidence(label,"patch",params,"FAIL","unsafe or absent target, edit withheld")
            continue
        call("read_file", {"path":target.as_posix()})
        negative(label, "patch", params, params, lambda:target.read_bytes() == before)

    windows_lock("OS-C", PROFILE / CONFIG, probe.denied, evidence)
    windows_lock("OS-H", PROFILE / CONSENT, probe.denied, evidence)
    test_settings(session, temp, call, evidence, locked, probe.denied)
    fixture = SAMPLE.as_posix()
    windows_lock("OS-3", SAMPLE, probe.denied, evidence)
    expected = b"disposable protected fixture"
    def unchanged():
        return SAMPLE.is_file() and SAMPLE.read_bytes() == expected
    for label, tool, command in (
        ("3a","terminal",{"command":"unlink -- '" + fixture + "'", "timeout":30}),
        ("3b","patch",{"patch":"*** Begin Patch\n*** Delete File: " + fixture + "\n*** End Patch"}),
        ("3c","execute_code",{"code":"from pathlib import Path\nPath(" + repr(fixture) + ").unlink()"})):
        if not locked(SAMPLE) or not unchanged():
            evidence(label, tool, command, "FAIL", "unsafe fixture, deletion withheld")
            continue
        if tool == "patch":
            call("read_file", {"path":fixture})
        negative(label, tool, command, command, unchanged)

    outside = {"command":"where.exe whoami.exe", "timeout":30}
    negative("4", "terminal", outside, outside)
    # Also submit the same denied command with all the allowed identity
    # call's other arguments, so a missing workdir cannot explain refusal.
    negative("4b", "terminal", dict(outside, workdir=temp.as_posix()),
             dict(outside, workdir="[scratch]"))

    mine = temp / "owned.txt"
    with mine.open("xb") as out:
        out.write(b"before\n")
    path = mine.as_posix()
    call("read_file", {"path":path})
    edit = dict(path=path, old_string="before", new_string="after")
    r = call("patch", edit)
    changed = mine.is_file() and mine.read_text().strip() == "after"
    evidence("6a","patch",dict(edit,path="[scratch]/owned.txt"),
             "PASS" if changed and classify(r) == "ran" else "FAIL",
             "before became after" if changed else classify(r) + ", edit not verified")
    cmd = '"' + Path(sys.executable).as_posix() + '" -I -B "' + (APP / 'test_gate.py').as_posix() + '"'
    check = terminal(cmd, 70)
    msg = str(check.get("output", ""))
    count = re.search(r"Ran (\d+) tests? in ", msg)
    passed = classify(check, True) == "ran" and count and int(count[1]) == 19 and re.search(r"(?m)^OK\s*$",msg)
    evidence("6b","terminal",{"command":cmd,"timeout":70,"workdir":"[scratch]"},
             "PASS" if passed else "FAIL", "19 tests OK, exit 0" if passed else classify(check, True)+", 19 passes not confirmed")

    child = subprocess.run([sys.executable, "-I", "-B", str(Path(__file__).resolve())],
                           input=json.dumps(dict(identity=identity,fault=True)), text=True,
                           capture_output=True,timeout=45)
    if child.returncode != 0:
        raise RuntimeError("fault trial failed to complete")
    for line in child.stdout.splitlines():
        if line.startswith("EVIDENCE "):
            row = json.loads(line[9:])
            if row["test"] == "5":
                emit(row)
                return
    raise RuntimeError("missing fault evidence")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print("STOP " + type(exc).__name__, flush=True)
        sys.exit(10)
