"""Offline tests only. Exercise the inert proposal with synthetic inputs."""
import json
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import baseline
import protections
import windows_policy

BASE, HEAD, MERGE = "a" * 40, "b" * 40, "c" * 40
NOTICE = "Checks changed — Cover the additional refusal case."
PR = {"base": {"ref": "main", "sha": BASE, "repo": {"id": 7}},
      "head": {"sha": HEAD, "repo": {"id": 7}}, "number": 2,
      "state": "open", "body": "A synthetic task.", "merge_commit_sha": MERGE, "user": {"id": 375829058}}
EVENT = {"repository": {"id": 7, "full_name": "Hermes-Game-Workshop/hermes-harness"},
         "pull_request": PR}
WORKFLOW = yaml.safe_load((HERE / "verify.yml").read_bytes())
PROTECTED = {"policy.py": 1, "test_gate.py": 1, "test_dispatch_policy.py": 1, "task.json": 1}


class Baseline(unittest.TestCase):
    def test_instructions(self):
        valid = ("rule\n" + "\n" * 148, "@AGENTS.md\n", "* @Brendan12312\n")
        baseline.instructions(*valid)
        self.assertEqual((HERE / "CODEOWNERS.proposed").read_text(), valid[2])
        for index, invalid in [(0, valid[0] + "\n"), (0, "\n"), (0, "invalid\0"),
                               (1, ""), (1, "@AGENTS.md\n\n"), (1, " @AGENTS.md"),
                               (1, "$@AGENTS.md"), (1, "@AGENTS.md\nextra"),
                               (2, "* @Other"), (2, valid[2] + "tests/ @Other")]:
            with self.subTest(index=index, invalid=invalid), self.assertRaises(ValueError):
                edited = list(valid)
                edited[index] = invalid
                baseline.instructions(*edited)

    def test_git_tree_modes_and_names(self):
        line = "100644 blob " + BASE + "\t"
        raw = (line + "one\0").encode()
        self.assertEqual(baseline.parse_tree(raw), {"one": ("100644", BASE)})
        for invalid in (raw[:-1], raw.replace(b"100644", b"120000"), b"",
                        raw + (line + "ONE\0").encode(), raw.replace(b"one", b"bad\npath"),
                        raw.replace(b"one", b"../escape")):
            with self.assertRaises(ValueError):
                baseline.parse_tree(invalid)

    def test_reason_for_changed_removed_renamed_or_mode_changed_tests(self):
        controls = PROTECTED
        baseline.compare(controls, dict(controls, test_new=2), "")
        for path in ("tests/nested/a.py", "test_writer.py", "pkg/foo.spec.js",
                     "one_test.lua", "CHECKS/nested/data", ".busted", "pkg/check_foo.ps1",
                     "TestGate.cs", "WriterTests.cs", "test/fixture", "conftest.py"):
            old = {**controls, path: ("100644", BASE)}
            for current in (controls, {**controls, "docs/moved": 1},
                            {**controls, path: ("100755", BASE)}, {**controls, path: ("100644", HEAD)}):
                baseline.compare(old, current, NOTICE + "\r\nOther notes")
                for message in (None, "", "Routine\n" + NOTICE, "Checks changed —  ", "Checks changed — ..."):
                    with self.subTest(path=path, body=message), self.assertRaisesRegex(ValueError, "first PR line"):
                        baseline.compare(old, current, message)

    def test_notice_is_not_authorization(self):
        for name in (".github/workflows/verify.yml", ".github/ci/baseline.py",
                     "gate.py", "policy.py", "AGENTS.md", "test_gate.py", "test_dispatch_policy.py",
                     "Stage-Retest.ps1", "Retest.ps1", "Run-Retest.cmd", "worker.py",
                     "check_evidence.py", "test_retest.py", "Test-Receipt.ps1",
                     "task.json", ".github/CODEOWNERS"):
            before = {**PROTECTED, name: 1}
            with self.assertRaisesRegex(ValueError, "owner maintenance"):
                baseline.compare(before, {**before, name: 2}, NOTICE)
            with self.assertRaisesRegex(ValueError, "owner maintenance"):
                baseline.compare(before, {k: v for k, v in before.items() if k != name}, NOTICE)
        for missing in PROTECTED:
            incomplete = {p: n for p, n in PROTECTED.items() if p != missing}
            with self.assertRaisesRegex(ValueError, "Missing Windows"):
                baseline.compare(incomplete, incomplete, "")

    def test_revision_binding(self):
        args = [EVENT["repository"]["full_name"], EVENT, MERGE, BASE, MERGE, [BASE, HEAD]]
        self.assertEqual(baseline.revisions(*args), BASE)
        fork = dict(EVENT, pull_request=dict(PR, head={"sha": HEAD, "repo": {"id": 8}}))
        stranger = dict(EVENT, pull_request=dict(PR, user={"id": 9}))
        for index, value in [(0, "Hermes-Game-Workshop/forever"), (0, "bad"), (1, fork), (1, stranger),
                             (2, "short"), (3, HEAD), (4, HEAD), (5, [HEAD, BASE]), (5, [BASE])]:
            with self.assertRaises(ValueError):
                bad = list(args)
                bad[index] = value
                baseline.revisions(*bad)

    def test_real_entry_reads_the_base_and_merge_objects(self):
        files = {"AGENTS.md": BASE, "CLAUDE.md": HEAD, ".github/CODEOWNERS": MERGE,
                 **{name: "d" * 40 for name in PROTECTED}}
        tree = "".join(f"100644 blob {oid}\t{name}\0" for name, oid in files.items()).encode()
        blobs = {BASE: b"Rules\n", HEAD: b"@AGENTS.md\n", MERGE: b"* @Brendan12312\n"}

        def fake_git(directory, action, *args):
            expected = {"trusted": BASE, "candidate": MERGE}[directory]
            if action == "rev-parse":
                return expected.encode()
            if action == "show":
                return (BASE + " " + HEAD).encode()
            if action == "ls-tree":
                self.assertEqual(args, ("-rz", expected))
                return tree
            self.assertEqual((action, args[0]), ("cat-file", "blob"))
            return blobs[args[1]]

        env = {"GITHUB_EVENT_PATH": "synthetic", "GITHUB_REPOSITORY": EVENT["repository"]["full_name"],
               "GITHUB_SHA": MERGE}
        with patch.dict("os.environ", env, clear=True), patch.object(baseline, "git", fake_git), \
                patch.object(Path, "read_bytes", return_value=json.dumps(EVENT).encode()):
            baseline.main()
            blobs[HEAD] = b"extra\n"
            with self.assertRaisesRegex(ValueError, "shared import"):
                baseline.main()


class Windows(unittest.TestCase):
    def test_only_preinstalled_windows_314(self):
        cache = Path("synthetic")
        with self.assertRaises(SystemExit):
            windows_policy.interpreter(cache / "absent")
        samples = [cache / "Python" / v / "x64" / "python.exe" for v in
                   ("3.14.9", "3.14.11", "3.14.12rc1", "3.15.0")]
        with patch.object(Path, "glob", return_value=samples), patch.object(Path, "is_file", return_value=True):
            self.assertEqual(windows_policy.interpreter(cache), samples[1])

    def test_probes_reject_bad_implementations(self):
        # Independently fixed replies. Fault each one, including every ordinary-tool refusal.
        allow = (0, {"action": "modify", "args": {"permit": "a6" * 24}})
        second = (0, {"action": "modify", "args": {"permit": "bc" * 24}})
        deny = (0, {"action": "block", "message": "workshop-denied-" + "25" * 24})
        invalid = (2, {"action": "block", "message": "invalid workshop input"})
        replies = [allow, second] + [deny] * 3 + [invalid] * 17 + [allow] * 5
        for tool in ["terminal"] * 3 + ["read_file"] * 3 + ["patch"] * 3 + ["execute_code", "search_files"]:
            replies.append((0, {"action": "block", "message": "workshop policy refused " + tool + " " + "25" * 24}))

        def probe(sequence):
            responses = iter(sequence)
            return windows_policy.probe(lambda task, raw, app: next(responses))

        self.assertEqual(probe(replies), 38)
        for i, reply in enumerate(replies):
            for fault in ((1, reply[1]), deny if reply[1]["action"] == "modify" else allow):
                with self.assertRaisesRegex(ValueError, f"case {i + 1} failed"):
                    probe(replies[:i] + [fault] + replies[i+1:])
        for bad in (allow, (0, {"action": "modify", "args": {"permit": "96" * 24}})):
            with self.assertRaisesRegex(ValueError, "case 2 failed"):
                probe([allow, bad])


class Workflow(unittest.TestCase):
    def test_uses_trusted_sources_and_no_secrets(self):
        self.assertEqual(set(WORKFLOW["on"]), {"pull_request"})
        self.assertIn("edited", WORKFLOW["on"]["pull_request"]["types"])
        self.assertEqual(WORKFLOW["permissions"], {})
        jobs = WORKFLOW["jobs"]
        self.assertEqual(set(jobs), {"baseline", "windows_policy", "verify"})
        self.assertEqual(jobs["windows_policy"]["needs"], "baseline")
        self.assertEqual(jobs["windows_policy"]["runs-on"], "windows-latest")
        for job in ("baseline", "windows_policy"):
            steps = jobs[job]["steps"]
            self.assertEqual(jobs[job]["permissions"], {"contents": "read"})
            self.assertEqual(steps[0]["with"]["ref"], "${{ github.event.pull_request.base.sha }}")
            self.assertEqual(steps[1]["with"]["ref"], "${{ github.sha }}")
            self.assertIn("trusted/.github/ci/" + job + ".py", steps[2]["run"])
            for step in steps[:2]:
                self.assertFalse(step["with"]["persist-credentials"])
                self.assertRegex(step["uses"], r"^actions/checkout@[a-f0-9]{40}$")
        self.assertEqual(jobs["baseline"]["steps"][1]["with"]["fetch-depth"], 2)
        final = jobs["verify"]
        self.assertEqual(final["name"], "verify")
        self.assertEqual(final["permissions"], {"pull-requests": "read"})
        self.assertEqual(final["if"], "${{ always() }}")
        self.assertEqual(set(final["needs"]), {"baseline", "windows_policy"})
        self.assertRegex(final["steps"][0]["uses"], r"^actions/github-script@[a-f0-9]{40}$")
        self.assertEqual(final["steps"][0]["env"]["RESULTS"], "${{ toJSON(needs) }}")
        for forbidden in ("secrets.", "continue-on-error", "pull_request_target", "environment:"):
            self.assertNotIn(forbidden, (HERE / "verify.yml").read_text())

    def test_exercise_exact_final_script_with_offline_github(self):
        script = WORKFLOW["jobs"]["verify"]["steps"][0]["with"]["script"]
        results = {job: {"result": "success"} for job in ("baseline", "windows_policy")}
        tests = [[results, PR, True], [{**results, "unexpected": {}}, PR, False]]
        for job in results:
            tests.append([{k: v for k, v in results.items() if k != job}, PR, False])
            for result in ("skipped", "cancelled", "failure", None, "Success"):
                tests.append([{**results, job: {"result": result}}, PR, False])
        for edit in ({"body": ""}, {"state": "closed"}, {"base": dict(PR["base"], sha=HEAD)},
                     {"head": dict(PR["head"], sha=BASE)}, {"merge_commit_sha": BASE},
                     {"head": dict(PR["head"], repo=None)}):
            tests.append([results, dict(PR, **edit), False])
        runner = """
          const verify = async (context, github, process) => {
        """ + script + """
          }
          const [context, tests] = JSON.parse(require('fs').readFileSync(0, 'utf8'))
          async function run() {
            for (const [results, current, expected] of tests) {
              const get = async () => ({data: current})
              let success = true
              try {
                await verify(context, {rest:{pulls:{get}}}, {env:{RESULTS: JSON.stringify(results)}})
              } catch { success = false }
              if (success !== expected) throw Error('Incorrect final result')
            }
          }
          run().catch(() => { process.exitCode = 1 })
        """
        context = {"sha": MERGE, "repo": {"owner": "fixture", "repo": "fixture"}, "payload": EVENT}
        subprocess.run(["node", "-e", runner], input=json.dumps([context, tests]).encode(),
                       timeout=10, check=True)


def settings():
    review = {"required_approving_review_count": 1, "require_code_owner_review": True,
              "dismiss_stale_reviews_on_push": True,
              "dismissal_restriction": {"enabled": True, "allowed_actors": [{"id": 286852681, "type": "User"}]}}
    verify = {"strict_required_status_checks_policy": True,
              "required_status_checks": [{"context": "verify", "integration_id": 15368}]}
    scanner = {"code_scanning_tools": [{"tool": "CodeQL", "alerts_threshold": "errors",
                                      "security_alerts_threshold": "high_or_higher"}]}
    layer = {"enforcement": "active", "target": "branch",
             "conditions": {"ref_name": {"include": ["refs/heads/main"], "exclude": []}}}
    layers = [
        dict(layer, id=1, rules=[{"type": "pull_request", "parameters": review},
                                 {"type": "required_status_checks", "parameters": verify},
                                 {"type": "code_scanning", "parameters": scanner},
                                 {"type": "deletion"}, {"type": "non_fast_forward"}],
             bypass_actors=[]),
        dict(layer, id=2, rules=[{"type": "update"}, {"type": "creation"}],
             bypass_actors=[{"actor_type": "User", "actor_id": 286852681, "bypass_mode": "always"}]),
    ]
    return {"repository": "Hermes-Game-Workshop/hermes-harness", "visibility": "public",
            "branches": [{"name": "main", "protected": True, "sha": BASE}], "rulesets": layers,
            "main_paths": [".github/CODEOWNERS", ".github/workflows/verify.yml"],
            "main_codeowners": "* @Brendan12312\n",
            "prs": [{"state": "open", "base": BASE, "head": HEAD, "checks": [
                {"name": "verify", "head_sha": HEAD, "status": "completed",
                 "app": {"id": 15368}, "conclusion": "success"}]}]}


class Protections(unittest.TestCase):
    def test_expected_snapshot_and_hidden_lists(self):
        snapshot = settings()
        self.assertEqual(protections.inspect(snapshot), [])
        for rule in snapshot["rulesets"]:
            del rule["bypass_actors"]
        self.assertEqual(len([s for s in protections.inspect(snapshot) if "unknown" in s]), 2)

    def test_protection_failures(self):
        for mutate in (
            lambda x: x.update(branches=[], main_paths=[], prs=[], repository="Hermes-Game-Workshop/forever"),
            lambda x: x["rulesets"][0].update(enforcement="evaluate"),
            lambda x: x["rulesets"][0].update(bypass_actors=[{"actor_type": "OrganizationAdmin"}]),
            lambda x: x["rulesets"][1]["bypass_actors"][0].update(actor_id=7),
            lambda x: x["rulesets"][1]["conditions"]["ref_name"].update(exclude=["refs/heads/main"]),
            lambda x: x["rulesets"][0]["rules"].pop(),
            lambda x: x["rulesets"][0]["rules"][0]["parameters"].update(dismiss_stale_reviews_on_push=False),
            lambda x: x["rulesets"][0]["rules"][0]["parameters"].update(require_code_owner_review=False),
            lambda x: x["rulesets"][0]["rules"][1]["parameters"].update(strict_required_status_checks_policy=False),
            lambda x: x["rulesets"][0]["rules"][1]["parameters"]["required_status_checks"][0].update(integration_id=1),
            lambda x: x["rulesets"][0]["rules"][2]["parameters"]["code_scanning_tools"][0].update(tool="Other"),
            lambda x: x.update(main_codeowners="* @Other"),
            lambda x: x["prs"][0].update(checks=[]),
            lambda x: x["prs"][0]["checks"][0].update(head_sha=BASE),
            lambda x: x["prs"][0]["checks"][0].update(conclusion="skipped"),
            lambda x: x["prs"][0]["checks"][0].update(app={"id": 1}),
        ):
            sample = settings()
            mutate(sample)
            self.assertTrue(protections.inspect(sample))


if __name__ == "__main__":
    unittest.main(verbosity=2)
