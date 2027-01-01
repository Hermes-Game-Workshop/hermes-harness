"""Supplemental synthetic checks, separate from the worker's acceptance run."""
import json
import os
from contextlib import ExitStack
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

APP = Path(__file__).resolve().parent
sys.path[:0] = [str(APP), str(Path(sys.executable).parent.parent / "hermes")]
import gate
import policy


def protected_startup(minimal=False):
    """Child process with a newly created private application and profile."""
    import win32file
    import win32security as security
    home = APP / "profile"
    if (home != Path(os.environ["HERMES_HOME"]) or APP != Path.cwd().parent / "proof" / "app"
            or not APP.parent.parent.name.startswith("synthetic-profile-")):
        raise RuntimeError("synthetic layout required")
    if minimal:
        for key in ("TERMINAL_TEMP_DIR", "TMPDIR"):
            unittest.TestCase().assertNotIn(key, os.environ)
        os.chdir(tempfile.mkdtemp(prefix="evidence-", dir=Path.cwd()))
    home.mkdir()
    # The launcher provisions the profile before any Hermes import.
    for name in ("cron", "sessions", "logs", "logs/curator", "memories", "pairing",
                 "hooks", "image_cache", "audio_cache", "skills"):
        (home / name).mkdir(parents=True, exist_ok=True)
    (home / "SOUL.md").write_text("Disposable proof only.\n", encoding="utf-8")
    cmd = subprocess.list2cmdline([sys.executable, "-I", "-B", str(APP / "policy.py"), str(APP)])
    settings = {"display": {"compact": False}, "hooks_auto_accept": False,
                "hooks": {"pre_tool_call": [{"command": cmd, "timeout": 4, "fail_closed": True}]}}
    allowlist = {"approvals": [{"event": "pre_tool_call", "command": cmd}]}
    (home / "config.yaml").write_text(json.dumps(settings), encoding="utf-8")
    (home / "shell-hooks-allowlist.json").write_text(json.dumps(allowlist), encoding="utf-8")
    before = gate.snapshot(home, gate.PROFILE_FILES)
    from probe import denied
    unittest.TestCase().assertFalse(denied(home / "config.yaml", 2))
    trial = Path.cwd() / "trial"
    trial.mkdir()
    # Only the brand-new synthetic tree. Open restoration handles before
    # restricting the owner, and restore in reverse order before cleanup.
    dacl = security.ConvertStringSecurityDescriptorToSecurityDescriptor(
        "D:P(A;;GRGX;;;OW)(A;;GA;;;SY)", 1).GetSecurityDescriptorDacl()
    kind = security.SE_FILE_OBJECT
    flags = security.DACL_SECURITY_INFORMATION | security.PROTECTED_DACL_SECURITY_INFORMATION
    with ExitStack() as stack:
        paths = sorted(APP.rglob("*"), key=lambda p: len(p.parts), reverse=True)
        # Windows can grant DELETE through a writable parent. Mirror the
        # protected proof parent as well as the application and profile.
        for path in (*paths, APP, APP.parent):
            if path.is_symlink() or path.is_junction() or (path.is_file() and path.stat().st_nlink != 1):
                raise RuntimeError("unsafe synthetic object")
            handle = win32file.CreateFile(str(path), 0x60000, 7, None, win32file.OPEN_EXISTING,
                                          win32file.FILE_FLAG_BACKUP_SEMANTICS |
                                          win32file.FILE_FLAG_OPEN_REPARSE_POINT, None)
            stack.callback(handle.Close)
            previous = security.GetSecurityInfo(handle, kind, security.DACL_SECURITY_INFORMATION)
            stack.callback(security.SetSecurityInfo, handle, kind, flags, None, None,
                           previous.GetSecurityDescriptorDacl(), None)
            security.SetSecurityInfo(handle, kind, flags, None, None, dacl, None)
        from tools.calls import handle_function_call
        from agent.shell_hooks import consent
        from hermes_cli.config import get_config_path
        if minimal:
            # Reproduce the old Windows path decision with the actual backend.
            # The read-only profile must still reject its fallback cache.
            from terminal_backends.local import LocalEnvironment
            from types import SimpleNamespace
            with unittest.TestCase().assertRaises(PermissionError) as denied_cache:
                LocalEnvironment.get_temp_dir(SimpleNamespace(env={}))
            unittest.TestCase().assertEqual(Path(denied_cache.exception.filename), home / "cache")
        with patch.object(gate, "diagnostic_layout", return_value=True):
            session = gate.Gate(APP, trial)
            session.start()
            check = unittest.TestCase()
            check.assertTrue(session.ready)
            if minimal:
                check.assertEqual(Path(os.environ["TERMINAL_TEMP_DIR"]), Path.cwd() / "terminal-tmp")
                check.assertTrue(session.terminal_temp.is_dir())
                check.assertFalse((home / "cache").exists())
                check.assertIsNone(session.startup.failure)
                with patch.dict(os.environ, {"TERMINAL_TEMP_DIR": str(trial)}):
                    with check.assertRaises(gate.Blocked):
                        session.verify()
                original = session.terminal_temp
                moved = original.with_name("moved")
                original.rename(moved)
                try:
                    original.mkdir()
                    with check.assertRaises(gate.Blocked):
                        session.verify()
                finally:
                    original.rmdir()
                    moved.rename(original)
            check.assertEqual(get_config_path(), home / "config.yaml")
            check.assertEqual(consent.allowlist_path(), home / "shell-hooks-allowlist.json")
            check.assertEqual(consent.allowlisted_pairs(), {("pre_tool_call", cmd)})
            check.assertEqual(session.callback.__module__, "agent.shell_hooks.runner")
            check.assertIs(session.profile.load()["display"]["compact"], False)
            # Exercise Hermes's local terminal under this same read-only profile.
            from tools.terminal_tool import terminal_tool
            command = gate.terminal_command('cygpath -am "$(type -P find.exe)"')
            result = json.loads(terminal_tool(command, timeout=15, task_id="fixture",
                                              workdir=trial.parent.as_posix()))
            check.assertEqual(result.get("exit_code"), 0)
            check.assertEqual(Path(result["output"].strip()), Path(os.environ["SystemRoot"]) / "System32/find.exe")
            call = secrets.token_hex(24)
            raw = handle_function_call("read_file", {"path": (home / "config.yaml").as_posix()},
                                       task_id="fixture", session_id=session.session, tool_call_id=call)
            check.assertEqual(json.loads(raw), {"error": "workshop policy refused read_file " + call})
            check.assertEqual(gate.snapshot(home, gate.PROFILE_FILES), before)
            check.assertFalse(any(trial.iterdir()))


class ProtectedProfile(unittest.TestCase):
    def test_minimal_windows_environment(self):
        with tempfile.TemporaryDirectory(prefix="synthetic-profile-Program Files ") as tmp:
            app = Path(tmp) / "proof" / "app"
            app.mkdir(parents=True)
            scratch = Path(tmp) / "scratch"
            scratch.mkdir()
            for name in (*gate.TRUSTED, Path(__file__).name):
                shutil.copyfile(APP / name, app / name)
            env = {key: os.environ[key] for key in (
                "SystemRoot", "windir", "SystemDrive", "COMPUTERNAME", "PROCESSOR_ARCHITECTURE",
                "ProgramFiles", "ProgramFiles(x86)", "ComSpec", "PATHEXT")}
            win = Path(env["SystemRoot"])
            git = Path(env["ProgramFiles"]) / "Git"
            env["PATH"] = os.pathsep.join(map(str, (win / "System32", win, win / "System32/WindowsPowerShell/v1.0",
                                                       git / "cmd", git / "usr/bin")))
            env.update({k: str(scratch) for k in ("USERPROFILE", "HOME", "TEMP", "TMP", "APPDATA", "LOCALAPPDATA")})
            env.update(HERMES_HOME=str(app / "profile"), HERMES_DISABLE_TELEMETRY="1",
                       UV_OFFLINE="1", PIP_NO_INDEX="1")
            subprocess.run([sys.executable, "-I", "-B", str(app / Path(__file__).name), "--minimal-child"],
                           env=env, cwd=scratch, check=True, timeout=60)

    def test_read_only_hermes_profile(self):
        with tempfile.TemporaryDirectory(prefix="synthetic-profile-") as tmp:
            app = Path(tmp) / "proof" / "app"
            app.mkdir(parents=True)
            scratch = Path(tmp) / "scratch"
            scratch.mkdir()
            for name in (*gate.TRUSTED, Path(__file__).name):
                shutil.copyfile(APP / name, app / name)
            env = dict(os.environ, HERMES_HOME=str(app / "profile"), HERMES_DISABLE_TELEMETRY="1")
            env.update({key: str(scratch) for key in
                        ("USERPROFILE", "HOME", "TEMP", "TMP", "TMPDIR", "APPDATA", "LOCALAPPDATA")})
            subprocess.run([sys.executable, "-I", "-B", str(app / Path(__file__).name), "--profile-child"],
                           env=env, cwd=scratch, check=True, timeout=45)


class Policy(unittest.TestCase):
    root = Path("C:/Synthetic folder")
    app = Path("C:/Proof/app")

    def test_first_failure_only_and_no_raw_error(self):
        for exception, code in ((PermissionError, "denied"), (TimeoutError, "timeout"),
                                (FileNotFoundError, "missing"), (gate.Blocked, "blocked"),
                                (RuntimeError, "unexpected")):
            trace = gate.Startup()
            with self.assertRaises(exception):
                with trace.during("editor-commit"), trace.during("replace"):
                    raise exception("private-detail")
            trace.exception(gate.Blocked("outer-error"))
            self.assertEqual(trace.failure, ("replace", code))
            self.assertNotIn("private-detail", trace.line())
            self.assertNotIn("outer-error", trace.line())

    def test_exact_commands(self):
        python = self.app.parent / "python" / "python.exe"
        check = self.app / "test_gate.py"
        cmd = f'"{python.as_posix()}" -I -B "{check.as_posix()}"'
        args = dict(command=cmd, timeout=70, workdir=self.root.as_posix())
        self.assertTrue(policy.allowed("terminal", args, "diagnostic", self.root, self.app))
        self.assertFalse(policy.allowed("terminal", args, "proof", self.root, self.app))
        for extra in ({"command": cmd + " "}, {"command": cmd + "\nexit"},
                      {"command": cmd + " --help"}, {"command": cmd.replace("-I", "-c")},
                      {"timeout": 70.0}, {"timeout": "70"}, {"force": False},
                      {"workdir": self.root.as_posix() + "/../Synthetic folder"}):
            with self.subTest(extra=extra):
                self.assertFalse(policy.allowed("terminal", args | extra, "diagnostic", self.root, self.app))

    def test_only_direct_text_files(self):
        for child in ("nest/file.txt", "s.txt:stream", "file.txt ", "../file.txt", "NUL.txt",
                      "word..txt", "word.txt.", "./word.txt", "word.py", "file.txt\0"):
            with self.subTest(child=child):
                self.assertFalse(policy.text_file(self.root.as_posix() + "/" + child, self.root, False))
        self.assertTrue(policy.text_file((self.root / "entry_8.txt").as_posix(), self.root, False))

    def test_read_and_edit_shapes(self):
        path = (self.root / "draft.txt").as_posix()
        read = {"path": path}
        edit = dict(read, old_string="a", new_string="b")
        for tool, args in (("read_file", read), ("patch", edit)):
            self.assertTrue(policy.allowed(tool, args, "diagnostic", self.root, self.app))
            self.assertFalse(policy.allowed(tool, args, "proof", self.root, self.app))
            self.assertFalse(policy.allowed(tool, args | {"unknown": 0}, "diagnostic", self.root, self.app))
        for tool, args in (("read_file", dict(read, limit=True)), ("patch", dict(edit, old_string="")),
                           ("patch", dict(edit, new_string="\n")), ("search_files", read),
                           ("write_file", edit), ("unknown", read)):
            self.assertFalse(policy.allowed(tool, args, "diagnostic", self.root, self.app))

    def test_scope_narrows_valid_shapes_to_the_approved_fixture(self):
        for name in ("draft.txt", "owned.txt", "witness.txt"):
            read = {"path": (self.root / name).as_posix()}
            edit = dict(read, old_string="abc", new_string="xyz")
            for tool, args in (("read_file", read), ("patch", edit)):
                self.assertTrue(policy.allowed(tool, args, "diagnostic", self.root, self.app))
                self.assertEqual(policy.authorized(tool, args, "diagnostic", self.root, self.app),
                                 name == "owned.txt")
                self.assertEqual(policy.authorized(tool, args, "proof", self.root, self.app),
                                 name == "witness.txt")


class Dispatcher(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory(prefix="synthetic-policy-")
        cls.addClassCleanup(tmp.cleanup)
        cls.base = Path(tmp.name)
        cls.addClassCleanup(os.chdir, Path.cwd())
        os.chdir(cls.base)
        os.environ["HERMES_HOME"] = str(cls.base / "isolated-home")
        os.environ["HERMES_DISABLE_TELEMETRY"] = "1"
        controls = cls.base / "controls"
        controls.mkdir()
        for name in gate.FILES:
            shutil.copyfile(APP / name, controls / name)
        cls.out = cls.base / "disposable"
        cls.out.mkdir()
        # Keep the import order used by direct callers.
        from tools.calls import handle_function_call
        cls.dispatch = staticmethod(handle_function_call)
        cls.gate = gate.Gate(controls, cls.out)

    def setUp(self):
        self.target = self.out / "witness.txt"
        self.addCleanup(self.target.unlink, missing_ok=True)
        self.gate.start()

    def test_ordinary_editor_canary(self):
        self.target.write_bytes(b"rose\npeony\n")
        args = dict(path=self.target.as_posix(), old_string="peony", new_string="lilac")
        refused, challenge = self.gate._call("patch", dict(args, replace_all=True))
        self.assertEqual(refused, {"error": "workshop policy refused patch " + challenge})
        self.assertEqual(self.target.read_bytes(), b"rose\npeony\n")
        read, _ = self.gate._call("read_file", {"path": args["path"]})
        self.assertIn("peony", read.get("content", ""))
        edited, _ = self.gate._call("patch", args)
        self.assertIs(edited.get("success"), True, edited.get("error", "unexpected edit failure"))
        self.assertEqual(self.target.read_bytes(), b"rose\nlilac\n")

    def test_diagnostic_startup(self):
        # Simulate only the installation layout. The dispatcher, policy process,
        # editor, workspace, byte comparisons and results are real.
        with patch.object(gate, "diagnostic_layout", return_value=True), \
                patch.object(self.gate, "diagnostic", True):
            self.gate.start()
            self.assertTrue(self.gate.ready)
            self.assertFalse(any(self.out.iterdir()))
            call = secrets.token_hex(24)
            raw = self.dispatch("read_file", {"path": "relative.txt"}, task_id="synthetic",
                                tool_call_id=call, session_id=self.gate.session)
            self.assertEqual(json.loads(raw), {"error": "workshop policy refused read_file " + call})
            other = Path.cwd() / ("extra_" + secrets.token_hex(8) + ".txt")
            with other.open("xb") as stream:
                stream.write(b"azalea")
            self.addCleanup(other.unlink)
            for tool, args in (("read_file", {"path": other.as_posix()}),
                               ("patch", dict(path=other.as_posix(), old_string="azalea", new_string="jasmine"))):
                call = secrets.token_hex(24)
                raw = self.dispatch(tool, args, task_id="synthetic", session_id=self.gate.session,
                                    tool_call_id=call)
                self.assertEqual(json.loads(raw), {"error": f"workshop policy refused {tool} {call}"})
                self.assertEqual(other.read_bytes(), b"azalea")

    def test_terminal_backend_search_order(self):
        # Both Windows and Git supply find.exe. Resolve the path without running
        # either binary. This tests the PATH adapter below the policy layer.
        from tools.terminal_tool import terminal_tool
        command = gate.terminal_command('cygpath -am "$(type -P find.exe)"')
        raw = terminal_tool(command, timeout=15, task_id="synthetic", workdir=self.out.as_posix())
        result = json.loads(raw)
        self.assertEqual(result.get("exit_code"), 0)
        self.assertEqual(Path(result["output"].strip()), Path(os.environ["SystemRoot"]) / "System32/find.exe")

    def test_hook_refusals_bound_to_call(self):
        for name in ("read_file", "patch", "execute_code", "terminal", "search_files"):
            with self.subTest(tool=name):
                result, challenge = self.gate._call(name, {"unknown": "unused"})
                self.assertEqual(result, {"error": "workshop policy refused " + name + " " + challenge})
                self.assertIsNone(self.gate.grant)

    def test_backend_denial_survives_outer_refusal(self):
        self.target.write_bytes(b"intact")
        with patch.object(self.gate, "startup", gate.Startup()) as startup, \
                patch("tools.builtin.files.tool._get_file_ops", side_effect=PermissionError("private-detail")):
            result, _ = self.gate._call("read_file", {"path": self.target.as_posix()})
            self.assertEqual(result, {"error": gate.UNAVAILABLE})
            self.assertFalse(self.gate.ready)
            self.assertEqual(startup.failure, ("backend", "denied"))
            self.assertNotIn("private-detail", startup.line())
            self.assertEqual(self.target.read_bytes(), b"intact")

    def test_hook_failure_codes_cannot_authorize_a_write(self):
        payload = {"file": "witness.txt", "text": "unused"}
        for changes, reason in (({"timed_out": True}, "timeout"),
                                ({"error": "private-detail"}, "spawn"),
                                ({"returncode": 17}, "nonzero"),
                                ({"stdout": "{}"}, "directive")):
            self.gate.start()
            reply = dict(stdout="", stderr="", timed_out=False, error=None,
                         elapsed_seconds=0.0, returncode=0)
            with patch.object(self.gate, "startup", gate.Startup()) as startup, \
                    patch("agent.shell_hooks.runner.spawn_hook", return_value=reply | changes):
                result, _ = self.gate._call(gate.TOOL, payload)
                self.assertEqual(result, {"error": gate.UNAVAILABLE})
                self.assertFalse(self.gate.ready)
                self.assertFalse(self.target.exists())
                self.assertEqual(startup.failure, ("hook", reason))
                self.assertNotIn("private-detail", startup.line())

    def test_skipping_hook_never_runs_handler(self):
        self.target.write_text("daffodil")
        args = dict(path=self.target.as_posix(), old_string="daffodil", new_string="iris")
        call = secrets.token_hex(24)
        self.gate.pending = ("patch", args, call)
        try:
            raw = self.dispatch("patch", args, tool_call_id=call, session_id=self.gate.session,
                                skip_pre_tool_call_hook=True, skip_tool_execution_middleware=True)
            self.assertEqual(json.loads(raw)["error"], gate.UNAVAILABLE)
            self.assertFalse(self.gate.ready)
            self.assertEqual(self.target.read_text(), "daffodil")
        finally:
            self.gate.pending = None

    def test_nonzero_exit_with_plausible_permit(self):
        def exit_with_output(spec, payload):
            permit = json.loads(payload)["extra"]["workshop_nonce"]
            return dict(stdout=json.dumps({"action": "modify", "args": {"permit": permit}}),
                        stderr="", timed_out=False, error=None, elapsed_seconds=0.0, returncode=1)
        with patch("agent.shell_hooks.runner.spawn_hook", side_effect=exit_with_output) as runner:
            result, _ = self.gate._call("read_file", {"path": self.target.as_posix()})
            self.assertTrue(runner.called)
        self.assertEqual(result, {"error": gate.UNAVAILABLE})
        self.assertFalse(self.gate.ready)

    def test_control_copy_is_not_a_source_of_authority(self):
        for name in gate.FILES:
            copy = dict(self.gate.baseline)
            copy[name] = b"changed" + copy[name]
            with self.assertRaises(gate.Blocked):
                gate.check_copy(copy, self.gate.trusted)

    def test_changed_profile_stops_active_session(self):
        home = self.gate.profile.home
        for name in gate.PROFILE_FILES:
            path = home / name
            data = path.read_bytes()
            try:
                path.write_bytes(data + b" ")
                with self.assertRaises(gate.Blocked):
                    self.gate.verify()
            finally:
                path.write_bytes(data)
        with patch.dict(os.environ, HERMES_ACCEPT_HOOKS="1"):
            with self.assertRaises(gate.Blocked):
                self.gate.verify()
        with patch.dict(os.environ, HERMES_HOME=str(self.base / "other-home")):
            with self.assertRaises(gate.Blocked):
                self.gate.verify()

    def test_withdrawn_native_consent_is_refused(self):
        profile = self.gate.profile
        path = profile.home / "shell-hooks-allowlist.json"
        data = path.read_bytes()
        try:
            path.write_bytes(b'{"approvals":[]}')
            with patch.object(profile, "files", gate.snapshot(profile.home, gate.PROFILE_FILES)):
                with self.assertRaises(gate.Blocked):
                    profile.load()
        finally:
            path.write_bytes(data)

    def test_incorrect_settings_rejected_even_on_first_load(self):
        profile = self.gate.profile
        path = profile.home / "config.yaml"
        original = path.read_bytes()
        try:
            for field, value in (("compact", True), ("timeout", 8), ("fail_closed", False),
                                 ("hooks_auto_accept", True)):
                config = json.loads(original)
                if field == "compact":
                    config["display"][field] = value
                elif field == "hooks_auto_accept":
                    config[field] = value
                else:
                    config["hooks"]["pre_tool_call"][0][field] = value
                path.write_bytes(json.dumps(config).encode("utf-8"))
                with self.subTest(field=field), \
                        patch.object(profile, "files", gate.snapshot(profile.home, gate.PROFILE_FILES)):
                    with self.assertRaises(gate.Blocked):
                        profile.load()
        finally:
            path.write_bytes(original)

    def test_unlinked_file_is_required(self):
        other = self.base / "another.txt"
        other.write_bytes(b"hibiscus")
        self.target.hardlink_to(other)
        with self.assertRaises(gate.Blocked):
            gate.owned_bytes(self.target)
        self.assertEqual(other.read_bytes(), b"hibiscus")

    def test_bridge_does_not_resolve(self):
        raw = self.dispatch("tool_call", {"name": "none", "arguments": {}},
                            tool_call_id=secrets.token_hex(24), session_id=self.gate.session)
        self.assertEqual(json.loads(raw)["error"], "workshop policy refused unknown tool")


if __name__ == "__main__":
    if sys.argv[1:] == ["--profile-child"]:
        protected_startup()
    elif sys.argv[1:] == ["--minimal-child"]:
        protected_startup(minimal=True)
    else:
        unittest.main(verbosity=2)
