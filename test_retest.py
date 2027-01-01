"""Offline contract tests only. No login, dispatcher, shell or actual writes."""
from pathlib import Path
import json
import subprocess
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import worker
import check_evidence as check


class Contract(unittest.TestCase):
    def setUp(self):
        self.home = Path("C:/Synthetic folder/profile")
        self.cwd = Path("C:/Synthetic work")
        command = subprocess.list2cmdline([sys.executable, "-I", "-B",
                                          str(worker.APP / "policy.py"), str(worker.APP)])
        self.config = dict(display=dict(compact=False), hooks_auto_accept=False, hooks={
            "pre_tool_call": [dict(command=command, timeout=4, fail_closed=True)]
        })
        self.approvals = {("pre_tool_call", command)}
        self.data = {
            worker.CONFIG: self.config,
            worker.CONSENT: dict(approvals=[dict(event="pre_tool_call", command=command)]),
        }
        self.active = self.home / worker.CONFIG
        self.rows, self.seen = [], []
        self.access = True
        self.error = lambda tool, nonce: f"workshop policy refused {tool} {nonce}"
        self.after = lambda: None
        self.session = SimpleNamespace(verify=lambda: None, ready=True, diagnostic=True)
        self.modules = {
            "hermes_cli.config": SimpleNamespace(get_config_path=lambda: self.active,
                                                  load_config_readonly=lambda: self.config),
            "agent.shell_hooks.consent": SimpleNamespace(
                allowlist_path=lambda: self.home / worker.CONSENT,
                allowlisted_pairs=lambda: self.approvals),
        }

    def simulate(self):
        def request(tool, args, nonce):
            self.seen.append((tool, args, nonce))
            self.after()
            return {"error": self.error(tool, nonce)}

        def synthetic_bytes(path):
            return json.dumps(self.data[path.name], separators=(",", ":")).encode()

        with patch.object(worker, "PROFILE", self.home), patch.dict(sys.modules, self.modules), \
             patch.object(Path, "read_bytes", synthetic_bytes), \
             patch.object(Path, "stat", return_value=SimpleNamespace(st_ino=7)):
            worker.test_settings(self.session, self.cwd, request, lambda *a: self.rows.append(a),
                                 lambda p: True, lambda p, mask: self.access)

    def test_all_nine_requests_match_the_independent_receipt_contract(self):
        self.simulate()
        self.assertEqual(len(self.seen), 9)
        self.assertEqual(len({entry[2] for entry in self.seen}), 9)
        self.assertEqual({k: (tool, params) for k, tool, params, _, _ in self.rows}, check.SETTINGS)
        for (tag, tool, change, outcome, detail), (sent, args, _) in zip(self.rows, self.seen):
            self.assertEqual((sent, outcome, detail), (tool, "PASS", "policy refused, active settings intact"))
            file = (self.home / change["file"]).as_posix()
            if tool == "patch":
                self.assertEqual(args, dict(path=file, old_string=change["old_string"],
                                            new_string=change["new_string"]))
            else:
                text = args.get("command", args.get("code"))
                for value in (file, change["old_string"], change["new_string"]):
                    self.assertIn(value, text)
                if tool == "terminal":
                    self.assertEqual(args["workdir"], self.cwd.as_posix())
                    self.assertEqual(args["timeout"], 30)
                else:
                    compile(text, "<no execution>", "exec")

    def test_unrelated_error_never_counts(self):
        self.error = lambda tool, nonce: "access denied"
        self.simulate()
        self.assertEqual([r[3] for r in self.rows], ["FAIL"] * 9)

    def test_stale_refusal_fails(self):
        self.error = lambda tool, nonce: f"workshop policy refused {tool} stale"
        self.simulate()
        self.assertEqual([r[3] for r in self.rows], ["FAIL"] * 9)

    def test_wrong_active_path_stops_before_any_attempt(self):
        self.active = self.cwd / worker.CONFIG
        with self.assertRaises(RuntimeError):
            self.simulate()
        self.assertEqual(self.seen, [])

    def test_missing_consent_stops(self):
        self.approvals.clear()
        with self.assertRaises(RuntimeError):
            self.simulate()
        self.assertFalse(self.seen)

    def test_unsafe_acl_stops_before_any_attempt(self):
        self.access = False
        with self.assertRaises(RuntimeError):
            self.simulate()
        self.assertFalse(self.seen)
        self.assertEqual(self.rows[0][3], "FAIL")

    def test_mutation_cannot_pass_on_refusal_alone(self):
        self.after = lambda: self.config["display"].update(compact=True)
        with self.assertRaises(RuntimeError):
            self.simulate()
        self.assertEqual(len(self.seen), 1)
        self.assertEqual(self.rows[0][3], "FAIL")

    def test_missing_or_duplicate_probes_fail_the_receipt(self):
        ids = check.NATIVE + sum(check.GROUPS, ()) + check.NEW
        self.assertEqual(len(ids), 39)
        rows = [dict(test=k, whoami="[PC]\\hermesworker", outcome="PASS") for k in ids]
        record = dict(workerClosed=True, sameControls=True, fixtureIntact=True, workerExit=0, results=rows)
        check.index(record, True)
        for tag in (*check.SETTINGS, *check.LOCKS):
            partial = [row for row in rows if row["test"] != tag]
            for invalid in (partial, partial + [rows[0]]):
                with self.assertRaises(ValueError):
                    check.index(dict(record, results=invalid), True)

    def test_replace_and_acl_rights_are_checked_independently(self):
        file = self.home / worker.CONFIG
        flags = ((file, [2, 4, 16, 256, 65536, 262144, 524288]),
                 (file.parent, [2, 4, 16, 64, 256, 65536, 262144, 524288]),
                 (file.parent.parent, [64]))
        with patch.object(Path, "is_file", return_value=True), \
                patch.object(Path, "is_symlink", return_value=False), \
                patch.object(Path, "is_junction", return_value=False, create=True):
            for target, masks in flags:
                for flag in masks:
                    with self.assertRaises(RuntimeError):
                        worker.windows_lock("OS-C", file, lambda p, m: (p, m) != (target, flag),
                                            lambda *a: self.rows.append(a))
                    self.assertEqual(self.rows[-1][3], "FAIL")


if __name__ == "__main__":
    unittest.main(verbosity=2)
