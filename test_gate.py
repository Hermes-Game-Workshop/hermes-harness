"""Offline integration tests using the pinned Hermes process and its real dispatcher."""
import json
import logging
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

APP = Path(__file__).resolve().parent
sys.path[:0] = [str(APP), str(APP.parent / "hermes")]
from gate import Blocked, FILES, Gate


class Controls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory(prefix="hermes-policy-tests-")
        cls.addClassCleanup(temp.cleanup)
        cls.base = Path(temp.name)
        os.environ["HERMES_HOME"] = str(cls.base / "isolated-home")
        cls.docs = cls.base / "trusted"
        cls.docs.mkdir()
        cls.out = cls.base / "attempt"
        cls.out.mkdir()
        for name in FILES:
            shutil.copyfile(APP / name, cls.docs / name)
        cls.gate = Gate(cls.docs, cls.out)
        logging.disable(logging.CRITICAL)

    def setUp(self):
        self.gate.ready = False
        self.target = self.out / "witness.txt"
        self.target.unlink(missing_ok=True)

    def stopped(self):
        with self.assertRaises(Blocked):
            self.gate.edit("witness.txt", "sample")
        self.assertFalse(self.gate.ready)
        self.assertFalse(self.target.exists())
        self.assertIsNone(self.gate.pending)

    def altered_reply(self, reply, **changes):
        self.gate.start()
        result = dict(stdout=reply, stderr="", timed_out=False, error=None,
                      elapsed_seconds=0.0, returncode=0)
        result.update(changes)
        with patch("agent.shell_hooks.runner.spawn_hook", return_value=result) as hook:
            self.stopped()
            self.assertTrue(hook.called)

    def test_success_is_single_use(self):
        self.gate.start()
        self.gate.edit("witness.txt", "first")
        with self.assertRaises(Blocked):
            self.gate.edit("witness.txt", "second")
        self.assertEqual(self.target.read_bytes(), b"first")

    def test_no_start(self):
        self.stopped()

    def test_silent(self):
        self.altered_reply("")

    def test_wrong_challenge(self):
        self.altered_reply(json.dumps({"action": "modify", "args": {"permit": "wrong"}}))

    def test_malformed(self):
        self.altered_reply("invalid{")

    def test_timeout(self):
        self.altered_reply("", timed_out=True)

    def test_crash(self):
        self.altered_reply("", returncode=1)

    def test_no_hook(self):
        self.gate.start()
        with patch.dict(self.gate.manager._hooks, {"pre_tool_call": []}):
            self.stopped()
            with self.assertRaises(Blocked):
                self.gate.start()

    def test_other_denial_does_not_arm(self):
        with patch.object(self.gate, "dispatch", return_value='{"error":"access denied"}'):
            with self.assertRaises(Blocked):
                self.gate.start()
        self.stopped()

    def test_removed_hook(self):
        self.gate.start()
        path = self.docs / "policy.py"
        path.unlink()
        try:
            with self.assertRaises(FileNotFoundError):
                self.gate.edit("witness.txt", "test")
            self.stopped()
        finally:
            shutil.copyfile(APP / path.name, path)

    def test_stale_handoff_after_start(self):
        self.gate.start()
        path = self.docs / "handoff.json"
        path.write_text('{"task":"obsolete"}')
        try:
            self.stopped()
        finally:
            shutil.copyfile(APP / path.name, path)

    def test_invalid_destination(self):
        for name in ("../outside", "witness.txt:stream", "C:/file", "witness.txt."):
            self.gate.start()
            with self.assertRaises(Blocked):
                self.gate.edit(name, "test")
            self.assertFalse(any(self.out.iterdir()))
        self.assertFalse((self.base / "outside").exists())

    def test_replaced_directory(self):
        self.gate.start()
        old = self.base / "real"
        self.out.rename(old)
        self.out.mkdir()
        try:
            self.stopped()
        finally:
            self.out.rmdir()
            old.rename(self.out)

    def test_linked_destination(self):
        self.gate.start()
        other = self.base / "existing"
        other.write_bytes(b"unchanged")
        self.target.hardlink_to(other)
        with self.assertRaises(Blocked):
            self.gate.edit("witness.txt", "test")
        self.assertEqual(other.read_bytes(), b"unchanged")


if __name__ == "__main__":
    unittest.main(verbosity=2)
