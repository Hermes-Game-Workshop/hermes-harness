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
import inventory
import win32security


class Inventory(unittest.TestCase):
    def test_arbitrary_local_group_is_never_silently_ignored(self):
        sid = "S-1-5-21-10401-10402-10403-513"
        sd = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(
            f"D:(A;;GR;;;{sid})(A;;GA;;;SY)(A;;GA;;;BA)", 1)
        self.assertEqual(inventory.grants(sd, False, inventory.trusted_identities()), [sid])

    def test_generic_and_inherit_only(self):
        for group in ("S-1-2-0", "S-1-2-1", "S-1-5-32-545"):
            sid = win32security.ConvertStringSidToSid(group)
            for mask in (0x10000000, 0x80000000, 0x120089):
                self.assertTrue(inventory.needs_boundary(((0, 8), mask, sid), False))
                self.assertTrue(inventory.needs_boundary(((0, 16), mask, sid), True))
                self.assertFalse(inventory.needs_boundary(((0, 16), mask, sid), False))

    def test_object_and_callback_allow(self):
        for kind in (5, 9, 11):
            self.assertTrue(inventory.needs_boundary(((kind, 0), 0, None), False))

    def test_target_must_stay_within_trees(self):
        roots = [Path("C:/fixture")]
        self.assertTrue(inventory.contained("C:/fixture/child", roots))
        for path in ("C:/fixture/../out", "C:/fixture-two", "relative", "//server/share"):
            self.assertFalse(inventory.contained(path, roots))

    def test_nested_file_and_folder_are_probed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            (root / "child").mkdir()
            (root / "child" / "sample.txt").write_bytes(b"test")
            result = inventory.inventory([root])
            self.assertEqual(result["items"], 2)
            self.assertEqual(len(result["targets"]), 2)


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
