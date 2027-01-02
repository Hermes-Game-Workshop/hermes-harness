"""One supervised worker login. Each scenario starts a new isolated interpreter."""
import hashlib
import ctypes
from ctypes import wintypes
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile


CASE = Path(__file__).resolve().parent
BASE = CASE.parent
PROOF = BASE / "proof"
DRIVER = Path(__file__).resolve()
sys.path[:0] = [str(CASE), str(PROOF / "hermes")]
from worker import worker_identity

GOOD = ("start", "restart", "context")
FAULTS = ("missing-hook", "unregistered", "timeout", "crash")
NEGATIVE = {"missing-state": "missing", "corrupt": "format", "stale-base": "revision",
            "older": "digest", "wrong-rules": "controls", "spent": "limits", "reconcile": "diverged"}
ORDER = (*GOOD, *FAULTS, *list(NEGATIVE)[:-1], "interrupted", "reconcile")


def require(ok):
    if not ok:
        raise RuntimeError("unexpected trial state")


def read_line(stream):
    raw = stream.readline(4097)
    require(len(raw) <= 4096 and raw.endswith(b"\n"))
    return raw.decode("ascii").rstrip("\r\n")


def send(*parts):
    print(" ".join(map(str, parts)), flush=True)


def identify(sid):
    return "[PC]\\" + worker_identity(sid).split("\\")[-1].lower()


def exact_word(expected):
    require(read_line(sys.stdin.buffer) == expected)


def blob(data):
    return hashlib.sha256(data).hexdigest().upper()


def audit_file(folder):
    """A second process verifies the workspace. No elevated process reads it."""
    path = folder / "owned.txt"
    info = path.lstat()
    require(path.resolve() == path and info.st_nlink == 1 and info.st_size == 33
            and not path.is_symlink() and not path.is_junction())
    data = path.read_bytes()
    require(re.fullmatch(rb"[a-f0-9]{32}\n", data))
    return blob(data)


def check_process(handle, sid):
    """Inspect a child in this login. Keep the original handle until confirmed gone."""
    import win32event
    import win32security

    require(win32event.WaitForSingleObject(handle, 0) == win32event.WAIT_TIMEOUT)
    token = win32security.OpenProcessToken(handle, 8)
    try:
        actual = win32security.GetTokenInformation(token, win32security.TokenUser)[0]
        require(win32security.ConvertSidToStringSid(actual) == sid)
    finally:
        token.Close()
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    image = kernel.QueryFullProcessImageNameW
    image.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
    size = wintypes.DWORD(32768)
    text = ctypes.create_unicode_buffer(size.value)
    require(image(int(handle), 0, text, ctypes.byref(size)) and Path(text.value) == Path(sys.executable))
    times = kernel.GetProcessTimes
    times.argtypes = [wintypes.HANDLE] + [ctypes.POINTER(ctypes.c_ulonglong)] * 4
    values = [ctypes.c_ulonglong() for _ in range(4)]
    require(times(int(handle), *(ctypes.byref(v) for v in values)))
    return values[0].value


def new_work(seed):
    require(re.fullmatch("[a-f0-9]{32}", seed))
    work = Path(tempfile.mkdtemp(prefix="continuity-", dir=BASE / "scratch"))
    require(work.resolve() == work and work.parent == BASE / "scratch")
    with (work / "owned.txt").open("xb") as out:
        out.write((seed + "\n").encode("ascii"))
    return work


def coordinator():
    sid = read_line(sys.stdin.buffer)
    who = identify(sid)
    send("LOGIN", who)
    persistent = None
    for name in ORDER:
        raw = read_line(sys.stdin.buffer)
        request = json.loads(raw)
        require(request["name"] == name)
        if name == "start" or name in FAULTS:
            work = new_work(request.pop("seed"))
            if name == "start":
                persistent = work
        else:
            work = persistent
            require(work.resolve() == work and work.parent == BASE / "scratch")
            previous = work / "terminal-tmp"
            require(previous.is_dir() and not previous.is_junction() and not previous.is_symlink()
                    and previous.resolve() == previous)
            destination = work / ("retired-" + name)
            require(destination.resolve() == destination and not destination.exists())
            previous.rename(destination)
        before = audit_file(work)
        child = subprocess.Popen([sys.executable, "-I", "-B", "-u", str(DRIVER), "child"],
                                 cwd=work, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                 stderr=subprocess.DEVNULL)
        created = check_process(int(child._handle), sid)
        send("CHILD", name, child.pid, created, before)
        exact_word("GO")
        hook = None
        request["identity"] = sid
        child.stdin.write(json.dumps(request).encode("ascii") + b"\n")
        child.stdin.flush()
        while True:
            event = read_line(child.stdout)
            require(event.split(" ", 1)[0] in {"IDENTITY", "LOADED", "EDITED", "REFUSED", "DONE", "STOP"})
            send(event)
            require(not event.startswith("STOP "))
            if name == "timeout" and event.startswith("REFUSED "):
                import win32event
                require(hook is not None and win32event.WaitForSingleObject(hook, 5000) == win32event.WAIT_OBJECT_0)
                send("HOOK-CLOSED", hook_id)
                exact_word("GONE")
                hook.Close()
                hook = None
            if event == "DONE":
                break
            if event.startswith(("EDITED ", "REFUSED ")):
                answer = read_line(sys.stdin.buffer)
                require(answer in ("TRIGGER", "RESTORED", "CUT", "FINISH"))
                child.stdin.write(answer.encode("ascii") + b"\n")
                child.stdin.flush()
                if name == "timeout" and answer == "TRIGGER":
                    # Service this message before waiting for the child's refusal.
                    # The hook is already gone by the time the child reports it.
                    import win32api
                    query = read_line(sys.stdin.buffer)
                    require(re.fullmatch(r"HOOK [1-9][0-9]{0,8}", query))
                    hook_id = int(query.split()[1])
                    hook = win32api.OpenProcess(0x101000, False, hook_id)
                    send("HOOKED", hook_id, check_process(hook, sid))
                if answer == "CUT":
                    break
        code = child.wait(timeout=30)
        send("EXIT", name, child.pid, code, audit_file(work))
        require(code == (73 if name == "interrupted" else 0))
        exact_word("GONE")
    require(identify(sid) == who)
    send("CLOSED", who)


def run_case():
    req = json.loads(read_line(sys.stdin.buffer))
    name = req["name"]
    require(name in ORDER and re.fullmatch("[a-f0-9]{32}", req["app"]))
    who = identify(req["identity"])
    send("IDENTITY", name, os.getpid(), who, req["run"])
    app = PROOF / ("candidate-" + req["app"])
    os.environ["HERMES_HOME"] = str(app / "profile")
    os.environ["HERMES_DISABLE_TELEMETRY"] = "1"
    sys.path.insert(0, str(app))
    import gate
    from resume import InvalidState, ResumeGate
    from tools.calls import handle_function_call
    from agent.shell_hooks import registry as hooks

    work = Path.cwd()
    trial = work / ("trial-" + name)
    trial.mkdir()
    target = work / "owned.txt"
    checkpoint = CASE / ("state-" + name + ".json" if name in NEGATIVE and name != "reconcile"
                         else "current.json")
    session = ResumeGate(app, trial, checkpoint, req)

    def call(tool, data):
        require(identify(req["identity"]) == who)
        result = handle_function_call(tool, data, task_id="continuity", session_id=session.session,
                                      tool_call_id=secrets.token_hex(24), enabled_tools=[gate.TOOL],
                                      enabled_toolsets=["workshop"])
        return json.loads(result)

    def patch(old, new):
        return call("patch", dict(path=target.as_posix(), old_string=old, new_string=new))

    def refuse(old, new):
        original = gate.owned_bytes(target)
        require(original == (old + "\n").encode("ascii") and old != new)
        reply = patch(old, new)
        require(reply == {"error": gate.UNAVAILABLE} and not session.ready and session.grant is None
                and gate.owned_bytes(target) == original)

    if name in NEGATIVE:
        try:
            session.start()
        except InvalidState as error:
            require(error.args == (NEGATIVE[name],) and not session.ready)
        else:
            raise RuntimeError("state accepted")
        old = gate.owned_bytes(target).decode("ascii").rstrip("\n")
        refuse(old, secrets.token_hex(16))
        refuse(old, secrets.token_hex(16))
        send("REFUSED", NEGATIVE[name], 0)
        exact_word("FINISH")
        send("DONE")
        return

    session.start()
    state = session.record
    require(session.ready and session.diagnostic and session.startup.layout == "111111")
    send("LOADED", state["sequence"], state["next"], state["planRounds"], state["codeRounds"],
         state["repairs"], state["changed"], state["result"], state["value"], state["target"],
         session.session)
    old, new = state["value"], state["target"]
    read = call("read_file", {"path": target.as_posix()})
    require(old in read.get("content", "") and not read.get("error"))
    require(patch(old, new).get("success") is True and session.ready
            and gate.owned_bytes(target) == (new + "\n").encode("ascii"))
    send("EDITED", blob(gate.owned_bytes(target)))
    if name == "interrupted":
        exact_word("CUT")
        os._exit(73)  # deliberate process loss after the edit, before a checkpoint
    if name in GOOD:
        exact_word("FINISH")
        session.verify()
        send("DONE")
        return

    exact_word("TRIGGER")
    key = session.callback.shell_hook_key
    if name == "unregistered":
        with hooks._registered_lock:
            hooks._registered.remove(key)
            session.manager._hooks["pre_tool_call"].remove(session.callback)
        require(not session.callbacks() and key not in hooks._registered)
    if name == "missing-hook":
        require(not (app / "policy.py").exists())
    require(session.ready and not session.startup.failure)
    prior = session.startup.timings["hook"]
    refuse(new, old)
    duration = session.startup.timings["hook"] - prior
    reason = {"missing-hook": "missing", "unregistered": "blocked",
              "timeout": "timeout", "crash": "nonzero"}[name]
    require(session.startup.failure and session.startup.failure[1] == reason)
    if name in {"timeout", "crash"}:
        require(session.startup.failure[0] == "hook")
    if name == "timeout":
        require(duration >= 4000)
    send("REFUSED", reason, duration)
    exact_word("RESTORED")
    if name == "unregistered":
        with hooks._registered_lock:
            hooks._registered.add(key)
            session.manager._hooks["pre_tool_call"].append(session.callback)
    session.verify()
    require(not session.ready)
    refuse(new, old)
    send("DONE")


def main():
    try:
        require(BASE == Path(os.environ["ProgramFiles"]) / "HermesWorkshop"
                and re.fullmatch("Continuity-[a-f0-9]{32}", CASE.name)
                and Path(sys.executable).resolve() == PROOF / "python/python.exe")
        if sys.argv[1:] == ["child"]:
            run_case()
        else:
            require(not sys.argv[1:])
            coordinator()
    except Exception as exc:
        send("STOP", type(exc).__name__ if type(exc).__name__ in (
            "Blocked", "InvalidState", "PermissionError", "TimeoutExpired", "FileNotFoundError") else "invalid")
        sys.exit(10)


if __name__ == "__main__":
    main()
