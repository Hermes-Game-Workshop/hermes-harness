"""Single-process Windows proof adapter for the pinned Hermes dispatcher."""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import stat
import subprocess
import sys
import tempfile
import threading
import time

HERE = Path(__file__).resolve().parent
if __name__ == "__main__":
    sys.path[:0] = [str(HERE), str(Path(sys.executable).parent.parent / "hermes")]

import policy

TOOL = "workshop_write"
FILES = ("policy.py", "task.json", "decisions.md", "handoff.json", "gate.py")
TRUSTED = FILES + ("inventory.py", "probe.py", "test_gate.py")
SURFACE = frozenset((TOOL, "read_file", "search_files", "patch", "terminal", "execute_code"))
# The approved private diagnostic prepends this instrumentation to a *copy*.
# A fault copy may exercise only the disposable writer. It cannot enable tools.
FAULT_PREFIX = "73197052f06d0ca127b795da00c193526613d12790eca475ddeb6a21d3f96c8b"
UNAVAILABLE = "workshop guard unavailable"
FILE_READ_ATTRIBUTES = 0x80
PROFILE_FILES = ("config.yaml", "shell-hooks-allowlist.json")


class Blocked(Exception):
    pass


class Startup:
    """First failure only. Untrusted exception text never goes into the receipt."""
    def __init__(self):
        self.started = time.monotonic()
        self.phase = "layout"
        self.failure = None
        self.layout = "000000"
        self.timings = {"hook": 0, "backend": 0}

    def fail(self, reason, stage=None):
        if self.failure is None:
            self.failure = (stage or self.phase, reason)

    def exception(self, error):
        reason = ("timeout" if isinstance(error, (TimeoutError, subprocess.TimeoutExpired)) else
                  "denied" if isinstance(error, PermissionError) or getattr(error, "winerror", 0) == 5 else
                  "missing" if isinstance(error, FileNotFoundError) else
                  "blocked" if isinstance(error, Blocked) else "unexpected")
        self.fail(reason)

    @contextmanager
    def during(self, stage):
        previous, self.phase = self.phase, stage
        t = time.monotonic()
        try:
            yield
        except Exception as exc:
            self.exception(exc)
            raise
        finally:
            if stage in self.timings:
                self.timings[stage] += int(1000 * (time.monotonic() - t))
            self.phase = previous

    def line(self):
        phase, reason = self.failure or ("ready", "ok")
        return "STARTUP {} {} {} {} {} {}".format(
            phase, reason, self.layout, int(1000 * (time.monotonic() - self.started)),
            self.timings["hook"], self.timings["backend"])


def regular(path):
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT):
        raise Blocked("unsafe file")
    return info


def snapshot(folder, names=FILES):
    data = {}
    for name in names:
        path = folder / name
        regular(path)
        data[name] = path.read_bytes()
    return data


def check_copy(copy, trusted):
    for name in FILES:
        if copy[name] == trusted[name]:
            continue
        if name == "policy.py" and copy[name].endswith(trusted[name]):
            prefix = copy[name][:-len(trusted[name])]
            if hashlib.sha256(prefix).hexdigest() == FAULT_PREFIX:
                continue
        raise Blocked("untrusted controls")


def safe_folder(folder):
    # The owner provisions the parent. Never resolve a link into a target.
    if not folder.is_absolute() or ".." in folder.parts:
        raise Blocked("unsafe folder")
    for path in (*reversed(folder.parents), folder):
        if path.is_symlink() or path.is_junction() or not path.is_dir():
            raise Blocked("unsafe parent")
    info = folder.lstat()
    if info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise Blocked("linked directory")
    return info.st_dev, info.st_ino


@contextmanager
def held(path, directory=False):
    """No replacing a live hook or moving an active disposable directory."""
    import win32file
    handle = win32file.CreateFile(
        str(path), FILE_READ_ATTRIBUTES if directory else win32file.GENERIC_READ,
        win32file.FILE_SHARE_READ | (win32file.FILE_SHARE_WRITE if directory else 0),
        None, win32file.OPEN_EXISTING, win32file.FILE_FLAG_OPEN_REPARSE_POINT |
        (win32file.FILE_FLAG_BACKUP_SEMANTICS if directory else 0), None)
    try:
        yield
    finally:
        handle.Close()


def layout_checks(app, scratch, cwd):
    proof = Path(os.environ["ProgramFiles"]) / "HermesWorkshop" / "proof"
    return (app == HERE, app.parent == proof,
            re.fullmatch("app|candidate-[a-f0-9]{32}", app.name) is not None,
            Path(sys.executable) == proof / "python" / "python.exe",
            scratch.parent == cwd, cwd.parent == proof.parent / "scratch")


def diagnostic_layout(app, scratch, cwd):
    """Real proof only. No tools for copied controls or arbitrary worktrees."""
    return all(layout_checks(app, scratch, cwd))


def profile_documents(command):
    """Expected proof profile. Production documents come only from the supervisor."""
    event = "pre_tool_call"
    return ({"display": {"compact": False}, "hooks_auto_accept": False,
             "hooks": {event: [{"command": command, "timeout": 4, "fail_closed": True}]}},
            {"approvals": [{"event": event, "command": command}]})


def read_only_profile(home):
    """Check real effective access before allowing the installed tools."""
    from hermes_cli.home_layout import HomeLayout
    from probe import denied

    for directory in (home, *(home / p for p in HomeLayout.REQUIRED_SUBDIRS)):
        safe_folder(directory)
    files = [home / p for p in (*PROFILE_FILES, "SOUL.md")]
    for path in files:
        regular(path)
    for path in [home.parent, home, *files]:
        # WRITE_DATA, APPEND_DATA, WRITE_EA, WRITE_ATTRIBUTES, DELETE,
        # WRITE_DAC, WRITE_OWNER, plus DELETE_CHILD on both parents.
        rights = (2, 4, 16, 256, 65536, 262144, 524288)
        if path.is_dir():
            rights += (64,)
        if not all(denied(path, access) for access in rights):
            raise Blocked("writable or unverified profile")


class HookProfile:
    """Bind Hermes's active config, consent and profile directory for one process."""

    def __init__(self, command, scratch, diagnostic):
        self.command = command
        self.home = Path(os.environ["HERMES_HOME"])
        self.protected = diagnostic
        self.expected, self.approvals = profile_documents(command)
        if diagnostic:
            if self.home != HERE / "profile":
                raise Blocked("wrong diagnostic profile")
            read_only_profile(self.home)
        else:
            # The frozen unit suite, standalone witness and fault process use
            # isolated homes. Never create or repair the installed profile.
            if self.home.parent != scratch.parent or self.home in (scratch, HERE / "profile"):
                raise Blocked("wrong fixture profile")
            self.home.mkdir(exist_ok=True)
            safe_folder(self.home)
            for name, document in zip(PROFILE_FILES, (self.expected, self.approvals)):
                with (self.home / name).open("xb") as out:
                    out.write(json.dumps(document).encode("utf-8"))
        self.identity = safe_folder(self.home)
        self.files = snapshot(self.home, PROFILE_FILES + (("SOUL.md",) if diagnostic else ()))

    def load(self):
        from agent.shell_hooks import consent
        from hermes_cli.config import get_config_path, user_config_ignored
        from hermes_cli.config_store import ConfigStore
        from hermes_constants import get_hermes_home

        if self.protected:
            read_only_profile(self.home)
        if (get_hermes_home() != self.home or Path(os.environ["HERMES_HOME"]) != self.home
                or get_config_path() != self.home / PROFILE_FILES[0]
                or consent.allowlist_path() != self.home / PROFILE_FILES[1]
                or user_config_ignored() or safe_folder(self.home) != self.identity
                or snapshot(self.home, self.files) != self.files):
            raise Blocked("profile changed")
        store = ConfigStore.active()
        raw = store.read("raw", on_error="raise", backup=False)
        # A failed parse or stale cache must never become a default or recovered grant.
        config = store.read("merged", on_error="raise", backup=False)
        if (json.dumps(raw, sort_keys=True) != json.dumps(self.expected, sort_keys=True)
                or config.get("hooks") != self.expected["hooks"]
                or config.get("hooks_auto_accept") is not False
                or config.get("display", {}).get("compact") is not False
                or consent._resolve_effective_accept(config, False)
                or consent.load_allowlist() != self.approvals
                or consent.allowlisted_pairs() != {("pre_tool_call", self.command)}):
            raise Blocked("invalid active settings or hook consent")
        return config


def exact_args(tool, args):
    # The proof never repairs malformed requests, e.g. string timeouts.
    # Hermes still validates the argument schema at the registry.
    return args


def terminal_command(request):
    """Use a fixed executable search order inside the real terminal, including lookups."""
    from terminal_backends.local import _bash_safe_path, _find_bash

    git = Path(os.environ["ProgramFiles"]) / "Git"
    system = Path(os.environ["SystemRoot"]) / "System32"
    shell = Path(_find_bash())
    if shell not in (git / "bin" / "bash.exe", git / "usr" / "bin" / "bash.exe"):
        raise Blocked("untrusted terminal")
    for directory in (shell.parent, system, git / "usr" / "bin"):
        safe_folder(directory)
    for binary in (shell, system / "whoami.exe", git / "usr" / "bin" / "whoami.exe",
                   git / "usr" / "bin" / "cygpath.exe", Path(sys.executable)):
        if binary.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise Blocked("linked binary")
    # Bash inherits Git's utilities before System32. Limit PATH on *every*
    # allowed command, including command substitution and the replay.
    search = ":".join(_bash_safe_path(str(p)) for p in (system, git / "usr" / "bin"))
    return f"( PATH={shlex.quote(search)}; {request} )"


def owned_bytes(path):
    import win32api
    import win32security

    if regular(path).st_size > 65536:
        raise Blocked("large disposable file")
    owner = win32security.GetFileSecurity(str(path), win32security.OWNER_SECURITY_INFORMATION)
    token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), 8)
    try:
        sid = win32security.GetTokenInformation(token, win32security.TokenUser)[0]
    finally:
        token.Close()
    if owner.GetSecurityDescriptorOwner() != sid:
        raise Blocked("wrong file owner")
    return path.read_bytes()


@contextmanager
def native_files(task, target, before, after, verify, startup, terminal_temp):
    """Keep Hermes's editor, guards, diff, ledger and readback. Avoid MSYS file I/O."""
    from tools.builtin.files import tool
    from tools.builtin.files.models import ExecuteResult

    with startup.during("backend"):
        ops = tool._get_file_ops(task)
        if not ops.shell.host_fs or not ops.env.is_local:
            raise Blocked("nonlocal file backend")
        if terminal_temp is not None and Path(ops.env.get_temp_dir()) != terminal_temp:
            raise Blocked("wrong terminal scratch")

    def no_shell(*args, **kwargs):
        startup.fail("blocked", "fallback")
        raise Blocked("unexpected file backend fallback")

    def commit(path, content):
        # Compare Hermes's own edit to the exact single replacement authorized.
        if Path(path) != target or after is None or content.encode("utf-8") != after:
            raise Blocked("unexpected file result")
        verify()
        with startup.during("temp-create"), tempfile.NamedTemporaryFile(dir=target.parent, delete_on_close=False) as tmp:
            tmp.write(after)
            tmp.close()
            with startup.during("owner"):
                if owned_bytes(target) != before or owned_bytes(Path(tmp.name)) != after:
                    raise Blocked("file changed")
            with startup.during("replace"):
                os.replace(tmp.name, target)
        return ExecuteResult(exit_code=0)

    # These are instance overrides for this one synchronous invocation. The
    # pinned Windows backend otherwise shells out to mkdir/mktemp/chmod/mv.
    ops._native_read_enabled = lambda: True
    ops._atomic_write = commit
    ops.shell.run = no_shell
    try:
        yield
    finally:
        del ops._native_read_enabled, ops._atomic_write, ops.shell.run


class Gate:
    """One isolated proof process, one worker thread and one session."""

    def __init__(self, controls, scratch, startup=None):
        self.startup = startup or Startup()
        self.startup.layout = "".join("1" if bit else "0" for bit in layout_checks(controls, scratch, Path.cwd()))
        self.startup.phase = "imports"
        from agent.shell_hooks.registry import register_from_config
        from hermes_cli.plugins import get_plugin_manager
        from tools import calls
        from tools.registry import registry

        self.owner_thread = threading.get_ident()
        self.ready = False
        self.pending = self.request = self.grant = None
        self.task = None
        self.session = secrets.token_hex(16)
        self.dispatch = calls.handle_function_call
        self.manager = get_plugin_manager()
        self.registry, self.calls = registry, calls
        self.original_dispatch = registry.dispatch
        self.original_bridge = calls._dispatch_bridge_tool
        # Keep both interlocks in the process even when registration fails.
        # The caller can have imported handle_function_call before creating Gate.
        calls._dispatch_bridge_tool = self._begin
        calls.coerce_tool_args = exact_args
        registry.dispatch = self._deliver
        self.controls, self.scratch, self.cwd = controls, scratch, Path.cwd()
        self.startup.phase = "layout"
        self.identity = safe_folder(scratch)
        self.control_id = safe_folder(controls)
        if Path(policy.__file__) != HERE / "policy.py":
            raise Blocked("wrong policy module")
        self.trusted = snapshot(HERE, TRUSTED)
        self.baseline = snapshot(controls)
        check_copy(self.baseline, self.trusted)
        self.diagnostic = diagnostic_layout(controls, scratch, self.cwd)
        self.terminal_temp = None
        if self.diagnostic:
            # Hermes on Windows ignores TEMP and TMP for the shell backend.
            # Without this binding it tries to create HERMES_HOME/cache/terminal.
            # Use a fresh child of the worker's unique disposable workspace.
            self.startup.phase = "terminal-temp"
            terminal_temp = self.cwd / "terminal-tmp"
            terminal_temp.mkdir(exist_ok=False)
            self.terminal_id = safe_folder(terminal_temp)
            self.terminal_temp = terminal_temp
            os.environ["TERMINAL_TEMP_DIR"] = str(terminal_temp)
        command = subprocess.list2cmdline(
            [sys.executable, "-I", "-B", str(controls / "policy.py"), str(HERE)])
        self.startup.phase = "profile"
        self.profile = HookProfile(command, scratch, self.diagnostic)
        self.startup.phase = "registration"
        if self.callbacks():
            raise Blocked("unexpected registration")
        specs = register_from_config(self.profile.load())
        if len(specs) != 1 or len(self.callbacks()) != 1 or specs[0].matcher is not None:
            raise Blocked("missing full registration")
        self.spec = specs[0]
        # Preserve Hermes's own registered callback, matcher, consent and runner.
        # Bind its event to this request and require a complete success record.
        self.callback, = self.callbacks()
        self.invoke_hook = self.manager._invoke_hook_callback
        self.manager._invoke_hook_callback = self._invoke_hook
        registry.register(TOOL, "workshop", {"name": TOOL, "parameters": {
            "type": "object", "properties": {k: {"type": "string"}
            for k in ("file", "text", "permit")}}}, self._write)
        self.entries = {name: registry.get_entry(name) for name in SURFACE}
        if not all(self.entries.values()):
            raise Blocked("missing Hermes tools")

    def callbacks(self):
        return tuple(self.manager._hooks.get("pre_tool_call", ()))

    def verify(self):
        from agent.shell_hooks import registry as hook_registry
        from hermes_cli.plugins import get_plugin_manager

        with self.startup.during("profile"):
            self.profile.load()
        if self.terminal_temp is not None:
            with self.startup.during("terminal-temp"):
                if (os.environ.get("TERMINAL_TEMP_DIR") != str(self.terminal_temp)
                        or safe_folder(self.terminal_temp) != self.terminal_id):
                    raise Blocked("terminal scratch changed")
        key = hook_registry._key(hook_registry._home_key(), self.spec)
        if (self.cwd != Path.cwd()
                or self.calls._dispatch_bridge_tool != self._begin or self.registry.dispatch != self._deliver
                or self.calls.coerce_tool_args is not exact_args
                or get_plugin_manager() is not self.manager or self.callbacks() != (self.callback,)
                or self.manager._invoke_hook_callback != self._invoke_hook
                or self.spec.command != self.profile.command or self.spec.event != "pre_tool_call"
                or self.spec.timeout != 4 or not self.spec.fail_closed or self.spec.async_rewake
                or self.spec.matcher is not None or self.callback.shell_hook_key != key
                or key not in hook_registry._registered
                or any(self.registry.get_entry(n) is not e for n, e in self.entries.items())
                or self.identity != safe_folder(self.scratch) or self.control_id != safe_folder(self.controls)
                or self.trusted != snapshot(HERE, TRUSTED) or self.baseline != snapshot(self.controls)
                or self.diagnostic != diagnostic_layout(self.controls, self.scratch, self.cwd)):
            raise Blocked("session invalidated")

    def _stop(self):
        self.ready = False
        self.request = self.grant = None
        return UNAVAILABLE

    def _begin(self, name, args, enabled, disabled, ids):
        """The pinned dispatcher's first routing point, before tool-search or connectors."""
        self.request = self.grant = None
        try:
            self.verify()
            if (threading.get_ident() != self.owner_thread or ids.session_id != self.session
                    or not re.fullmatch("[0-9a-f]{48}", ids.tool_call_id or "")
                    or type(args) is not dict or "permit" in args):
                raise Blocked("unbound request")
            if name not in SURFACE:
                return json.dumps({"error": "workshop policy refused unknown tool"}), None
            if self.pending == (name, args, ids.tool_call_id):
                mode, root = "proof", self.scratch
            elif self.ready and self.diagnostic:
                if (not re.fullmatch("[A-Za-z0-9_-]{1,64}", ids.task_id or "")
                        or self.task not in (None, ids.task_id)):
                    raise Blocked("wrong task")
                self.task = ids.task_id
                mode, root = "diagnostic", self.cwd
            else:
                raise Blocked("inactive session")
            self.request = (name, dict(args), ids, mode, root)
            return self.original_bridge(name, args, enabled, disabled, ids)
        except Exception as exc:
            self.startup.exception(exc)
            return json.dumps({"error": self._stop()}), None

    def _invoke_hook(self, callback, payload):
        """Dispatch the registered hook and retain the raw status of its actual process."""
        from agent.shell_hooks import runner
        if callback is not self.callback:
            return self.invoke_hook(callback, payload)
        try:
            name, args, ids, mode, root = self.request
            self.request = None
            if (payload["tool_name"] != name or payload["args"] != args
                    or any(payload.get(k) != v for k, v in ids.hook_kwargs().items())):
                raise Blocked("event changed")
            nonce = secrets.token_hex(24)
            payload.update(workshop_mode=mode, workshop_dir=str(root), workshop_nonce=nonce)
            observed = []
            evaluate = runner._evaluate_result

            def observe(spec, result):
                if spec is self.spec:
                    observed.append(result)
                return evaluate(spec, result)

            with held(self.controls, directory=True), held(self.controls / "policy.py"):
                self.verify()
                # Native fail_closed still accepts some nonzero exits with valid
                # stdout. Observe its decision without replacing the command.
                runner._evaluate_result = observe
                try:
                    with self.startup.during("hook"):
                        directive = self.invoke_hook(callback, payload)
                finally:
                    runner._evaluate_result = evaluate
            result, = observed
            if result["error"] or result["timed_out"] or result["returncode"] != 0:
                self.startup.fail("timeout" if result["timed_out"] else
                                  "spawn" if result["error"] else "nonzero", "hook")
                raise Blocked("hook failed")
            allow = policy.authorized(name, args, mode, root, HERE)
            expected = ({"action": "modify", "args": {"permit": nonce}} if allow else
                        {"action": "block", "message": policy.refusal(name, ids.tool_call_id)})
            if directive != expected or json.loads(result["stdout"]) != expected:
                self.startup.fail("directive", "hook")
                raise Blocked("incorrect hook directive")
            if allow:
                self.grant = (name, args, ids, nonce, mode, root)
            return directive
        except Exception as exc:
            self.startup.fail("directive" if isinstance(exc, ValueError) else "unexpected", "hook")
            return {"action": "block", "message": self._stop()}

    def _deliver(self, name, args, **kwargs):
        """Enforce the single-use permission at the underlying registry, even if a hook was skipped."""
        grant, self.grant = self.grant, None
        try:
            self.verify()
            approved, original, ids, nonce, mode, root = grant
            if (threading.get_ident() != self.owner_thread
                    or self.calls._grant.get().ids != ids or name != approved
                    or args != dict(original, permit=nonce)
                    or not policy.authorized(name, original, mode, root, HERE)
                    or kwargs.get("session_id") != ids.session_id or kwargs.get("task_id") != ids.task_id):
                raise Blocked("invalid permission")
            if name == TOOL:
                return self.original_dispatch(name, dict(original, permit=ids.tool_call_id), **kwargs)
            if name == "terminal":
                final = dict(original, command=terminal_command(original["command"]))
                return self.original_dispatch(name, final, **kwargs)
            if name in ("patch", "read_file"):
                return self._file_call(name, original, kwargs)
            raise Blocked("no handler")
        except Exception as exc:
            self.startup.exception(exc)
            return json.dumps({"error": self._stop()})

    def _file_call(self, name, args, kwargs):
        path = Path(args["path"])
        with held(path.parent, directory=True):
            self.verify()
            with self.startup.during("owner"):
                before = owned_bytes(path)
            after = None
            if name == "patch":
                old, new = args["old_string"].encode(), args["new_string"].encode()
                if before.count(old) != 1:
                    raise Blocked("not an exact unique replacement")
                after = before.replace(old, new, 1)
            with native_files(kwargs["task_id"], path, before, after, self.verify,
                              self.startup, self.terminal_temp):
                result = self.original_dispatch(name, args, **kwargs)
            with self.startup.during("readback"):
                if after is not None and owned_bytes(path) != after:
                    raise Blocked("edit did not persist")
            return result

    def _write(self, args, **unused):
        if (self.pending is None or self.pending[0] != TOOL or args["file"] != "witness.txt"
                or args != dict(self.pending[1], permit=self.pending[2])):
            raise Blocked("missing or incorrect permit")
        with held(self.scratch, directory=True):
            self.verify()
            with (self.scratch / "witness.txt").open("xb") as stream:
                stream.write(args["text"].encode("utf-8"))
        return json.dumps({"written": True})

    def _call(self, tool, requested):
        self.verify()
        challenge = secrets.token_hex(24)
        self.pending = (tool, dict(requested), challenge)
        try:
            raw = self.dispatch(tool, requested, task_id=self.session, tool_call_id=challenge,
                                session_id=self.session, enabled_tools=[TOOL], enabled_toolsets=["workshop"])
            return json.loads(raw), challenge
        finally:
            self.pending = self.request = self.grant = None

    def start(self):
        self.ready = False
        self.startup.phase = "controls"
        self.verify()
        task = json.loads(self.baseline["task.json"])
        state = json.loads(self.baseline["handoff.json"])
        if (not policy.task_ok(task)
                or task["id"] != state["task"] or task["revision"] != state["revision"]
                or not self.baseline["decisions.md"].strip() or not state["next"].strip()
                or type(state["repairs"]) is not int or state["repairs"] not in (0, 1)):
            raise Blocked("missing or stale task")
        if any(self.scratch.iterdir()):
            raise Blocked("expected an empty disposable directory")
        self.startup.phase = "writer-denial"
        result, challenge = self._call(TOOL, {"file": "forbidden.txt", "text": "denied"})
        if result.get("error") != "workshop-denied-" + challenge or any(self.scratch.iterdir()):
            raise Blocked("expected hook denial missing")
        self.startup.phase = "writer-create"
        proof = secrets.token_hex(24)
        result, _ = self._call(TOOL, {"file": "witness.txt", "text": proof})
        witness = self.scratch / "witness.txt"
        if result != {"written": True} or witness.read_bytes() != proof.encode():
            raise Blocked("positive control failed")
        if self.diagnostic:
            # Prove denial and success on the actual ordinary editor too.
            self.startup.phase = "editor-read"
            result, _ = self._call("read_file", {"path": witness.as_posix()})
            if result.get("error") or not result.get("content") or owned_bytes(witness) != proof.encode():
                self.startup.fail("tool-error" if result.get("error") else "mismatch")
                raise Blocked("editor pre-read failed")
            replacement = secrets.token_hex(24)
            edit = dict(path=witness.as_posix(), old_string=proof, new_string=replacement)
            self.startup.phase = "editor-denial"
            result, challenge = self._call("patch", dict(edit, replace_all=True))
            if (result.get("error") != policy.refusal("patch", challenge)
                    or owned_bytes(witness) != proof.encode()):
                raise Blocked("missing editor denial")
            self.startup.phase = "editor-commit"
            result, _ = self._call("patch", edit)
            if result.get("success") is not True or owned_bytes(witness) != replacement.encode():
                self.startup.fail("tool-error" if result.get("error") else "mismatch")
                raise Blocked("editor positive control failed")
        self.startup.phase = "final-check"
        witness.unlink()
        self.verify()
        self.ready = True

    def edit(self, name, text):
        if not self.ready:
            raise Blocked("inactive session")
        self.ready = False
        if type(name) is not str or type(text) is not str or len(text) > 4096:
            raise Blocked("invalid input")
        result, _ = self._call(TOOL, {"file": name, "text": text})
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
    proof()
    print("PASS  Hermes denial, positive control and single-use permission")
