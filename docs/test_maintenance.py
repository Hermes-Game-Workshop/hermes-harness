"""Offline control tests. Only use a trusted copy. No network, login or real ref changes."""
import json
from copy import deepcopy
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import yaml

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import baseline
import first_check as gate
import prepare_controls as build
import protections
from test_step2 import settings


def commit(directory, tree, *parents):
    args = ["git", "-C", directory, "-c", "user.name=Fixture",
            "-c", "user.email=fixture@users.noreply.github.com", "commit-tree", tree, "-m", "Offline check"]
    for parent in parents:
        args.extend(["-p", parent])
    return subprocess.check_output(args).decode().strip()


def checkout_objects(work, repo, revision):
    if not work.exists():
        build.git(repo, "init", "--quiet", "--bare", str(work))
        (work/"objects/info/alternates").write_bytes(((repo/"objects").as_posix()+"\n").encode("utf8"))
    build.git(work, "update-ref", "--no-deref", "HEAD", revision)


def event(repo, base, head):
    source = {"id": gate.IDS[repo], "full_name": repo, "private": False}
    return {"action": "synchronize", "sender": {"id": gate.OWNER}, "repository": source,
            "pull_request": {"base": {"sha": base, "ref": "main", "repo": source},
                             "head": {"sha": head, "ref": "maintenance/claude-discussion", "repo": source},
                             "draft":False,
                             "user": {"id": gate.BOT}, "number": 2, "state": "open",
                             "body": "Checks changed — Install reviewed controls and retire the old workflow."}}


class ProtectionTests(unittest.TestCase):
    def test_execution_is_bound_to_the_latest_complete_attempt(self):
        repo = gate.HARNESS
        a,b,c = (x*40 for x in "abc")
        pr = dict(base=a, head=b, merge=c, workflow_blob="d"*40, state="open", number=2, author_id=gate.BOT)
        reviewed = dict(pr, repository=repo, run_id=7, attempt=2, workflow_id=55)
        ok = dict(status="completed",conclusion="success")
        run = dict(ok, repository=dict(full_name=repo),head_repository=dict(full_name=repo),
                   id=7,run_attempt=2,run_number=12,workflow_id=55,event="pull_request",
                   path=gate.WORKFLOW,head_sha=b,pull_requests=[dict(number=2,base=dict(ref="main",sha=a),
                                                                    head=dict(sha=b))])
        check = dict(ok,name="verify",head_sha=b,id=66,app={"id":15368})
        jobs = [dict(ok,name=name,head_sha=b,run_id=7,
                     check_run_url=f"https://api.github.com/repos/{repo}/check-runs/{i}",
                     steps=[dict(ok, name=f"Proof {a} {b} {c} 7 2")])
                for i,name in enumerate(("baseline","windows_policy","verify"),64)]
        record = [repo,pr,reviewed,[run],[check],jobs]
        self.assertEqual(protections.verified_execution(*record),(7,2))
        for change in (lambda r:r[1].update(merge="f"*40),
                       lambda r:r[1].update(workflow_blob="f"*40),
                       lambda r:r[3][0].update(path="other.yml"),
                       lambda r:r[3].insert(0,dict(run,run_number=13,id=8,status="in_progress")),
                       lambda r:r[3].append(dict(run,run_attempt=3,conclusion="failure")),
                       lambda r:r[4].append(dict(check,id=67,conclusion="skipped")),
                       lambda r:r[4][0].update(app={"id":1}),
                       lambda r:r[5][1].update(steps=[]),
                       lambda r:r[5][0]["steps"][0].update(name="missing revision"),
                       lambda r:r[5][0].update(run_attempt=1),
                       lambda r:r[5][-1].update(check_run_url="wrong"),
                       lambda r:r[5].pop()):
            bad=deepcopy(record)
            change(bad)
            with self.assertRaises(ValueError):
                protections.verified_execution(*bad)
    def test_latest_result_wins(self):
        data = settings()
        jobs = data["prs"][0]["checks"]
        jobs[0]["id"] = 10
        jobs.insert(0, dict(jobs[0], id=9, conclusion="failure"))
        self.assertEqual(protections.inspect(data), [])
        for status in ("in_progress", "completed"):
            jobs[0].update(id=11, status=status)
            self.assertTrue(protections.inspect(data))
        jobs[0].update(id=10, conclusion="success")
        self.assertTrue(protections.inspect(data))

    def test_owner_last_push_conflict(self):
        data = settings()
        rule = next(r for r in data["rulesets"][0]["rules"] if r["type"] == "pull_request")
        rule["parameters"]["require_last_push_approval"] = True
        self.assertTrue(any("last-push" in e for e in protections.inspect(data)))

    def test_ordinary_path_boundaries(self):
        for name in ("continuity.py", "resume.py", "check_continuity.py", "test_continuity.py",
                     "ProcessWitness.cs", "Continuity.ps1", "Stage-Continuity.ps1", "Test-Continuity.ps1",
                     "new-module.py", "tests/a/AGENTS.md", "docs/tasks/CLAUDE.md", "tests/.gitattributes",
                     "docs/outgoing.py", "docs/verify.yml", "docs/tasks/nested/.github/readme.md",
                     "docs/CODEOWNERS.proposed", "tests/.gitmodules", "other/payload"):
            for before, after in (({}, {name: 1}), ({name: 1}, {}), ({name: 1}, {name: 2})):
                with self.subTest(name=name), self.assertRaisesRegex(ValueError, "owner maintenance"):
                    baseline.ordinary_paths(before, after)
        baseline.ordinary_paths({}, {"docs/tasks/proof.md": 1, "tests/test_one.py": 2})


class RepositoryTests(unittest.TestCase):
    """Real Git objects and ancestry. Use disposable repos only."""

    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory(prefix="workshop controls ")
        cls.addClassCleanup(tmp.cleanup)
        cls.work = Path(tmp.name).resolve()
        cls.objects = cls.work/"source.git"
        subprocess.run(["git", "init", "--quiet", "--bare", cls.objects], check=True)
        for rev in (build.BASE, build.WINDOWS, build.PREP):
            build.git(cls.objects, "fetch", "--no-tags", "--no-write-fetch-head", "--quiet",
                      str(HERE.parent), rev)
        files = build.get_tree(cls.objects, build.PREP)
        for p in HERE.iterdir():
            if p.is_file() and p.suffix in (".py", ".md", ".cjs", ".yml", ".proposed"):
                files["docs/" + p.name] = p.read_bytes().replace(b"\r\n", b"\n")
        cls.proposal = commit(cls.objects, build.build_tree(cls.objects, files), build.PREP)
        cls.harness, cls.forever = build.assemble(cls.objects, cls.proposal)
        cls.main = commit(cls.objects, build.build_tree(cls.objects, cls.harness), cls.proposal, build.WINDOWS)
        cls.seed = commit(cls.objects, build.build_tree(cls.objects, cls.forever))
        cls.addClassCleanup(os.chdir, Path.cwd())
        os.chdir(cls.work)

    def prepare(self, files, initial=True, forever=False, reverse=False):
        repo = gate.FOREVER if forever else gate.HARNESS
        base = self.seed if forever else build.BASE if initial else self.main
        tree = build.build_tree(self.objects, files)
        parents = (self.proposal, build.WINDOWS) if initial and not forever else (base,)
        head = commit(self.objects, tree, *parents)
        merge = commit(self.objects, tree, *((head, base) if reverse else (base, head)))
        checkout_objects(self.work/"trusted", self.objects, base)
        checkout_objects(self.work/"candidate", self.objects, merge)
        self.event = event(repo, base, head)
        if not initial or forever:
            self.event["pull_request"]["head"]["ref"] = "task/example"
        self.env = {"GITHUB_SHA": merge, "GITHUB_REPOSITORY": repo, "GITHUB_EVENT_NAME": "pull_request",
                    "GITHUB_ACTOR_ID": str(gate.OWNER), "GITHUB_ACTOR": "owner",
                    "GITHUB_TRIGGERING_ACTOR": "owner", "GITHUB_RUN_ATTEMPT": "1",
                    "GITHUB_EVENT_PATH": str(self.work/"event.json")}
        self.workflow = yaml.safe_load((self.forever if forever else self.harness)[gate.WORKFLOW])

    def embedded(self, job="baseline"):
        script = self.workflow["jobs"][job]["steps"][2]["run"]
        lines = script.splitlines()
        if job == "baseline":
            self.assertEqual((lines[0], lines[-1]), ("python3 -I -S -B - <<'PY'", "PY"))
            lines = lines[1:-1]
        else:
            self.assertEqual((lines[1], lines[-2]), ("@'", "'@ | python -X utf8 -I -S -B -"))
            lines = lines[2:-2]
        return ("\n".join(lines)+"\n").encode()

    def execute(self, success=True, match=None, job="baseline"):
        Path(self.env["GITHUB_EVENT_PATH"]).write_text(json.dumps(self.event), encoding="utf8")
        proc = subprocess.run([sys.executable, "-I", "-S", "-B", "-"], cwd=self.work, input=self.embedded(job),
                              env=os.environ | self.env, capture_output=True, timeout=40)
        self.assertEqual(proc.returncode == 0, success, proc.stderr.decode(errors="replace")[-900:])
        if match:
            self.assertIn(match, (proc.stdout+proc.stderr).decode(errors="replace"))

    def test_initial_manifest_and_windows_job(self):
        self.prepare(self.harness)
        self.assertNotIn(build.OLD, self.harness)
        self.assertEqual(self.harness["gate.py"], build.get_tree(self.objects, build.WINDOWS)["gate.py"])
        self.assertEqual(set(self.workflow["jobs"]), {"baseline", "windows_policy", "verify"})
        self.assertEqual(self.workflow["permissions"], {})
        self.assertNotIn("secrets.", self.harness[gate.WORKFLOW].decode())
        self.execute(match="Verified initial")
        compile(self.embedded("windows_policy"), "<windows>", "exec")
        self.env["GITHUB_RUN_ATTEMPT"] = "2"
        self.execute(match="Verified initial")
        self.env["GITHUB_TRIGGERING_ACTOR"] = "other"
        self.execute(False, "Owner maintenance", "windows_policy")

    def test_owner_recovery_and_powerShell_pipeline(self):
        self.prepare(self.harness)
        for action in ("edited","ready_for_review","reopened"):
            self.event["action"] = action
            self.execute(match="Verified initial")
        self.event["pull_request"]["draft"] = True
        self.execute(False, "Wrong repository")
        self.event["pull_request"]["draft"] = False
        self.event["sender"]["id"] = gate.BOT
        self.execute(False, "Owner maintenance")
        self.event["sender"]["id"] = gate.OWNER
        # Exercise the actual generated Windows pipe. The runner check must reject a local machine.
        win = self.workflow["jobs"]["windows_policy"]["steps"][2]["run"]
        wrapper = self.work/"verify.ps1"
        wrapper.write_bytes(win.encode("utf8"))
        Path(self.env["GITHUB_EVENT_PATH"]).write_text(json.dumps(self.event),encoding="utf8")
        self.env.update(RUNNER_ENVIRONMENT="offline", GITHUB_RUN_ATTEMPT="2")
        proc = subprocess.run(["pwsh","-NoProfile","-NonInteractive","-File",wrapper],cwd=self.work,
                              env=os.environ | self.env,capture_output=True,timeout=30)
        self.assertNotEqual(proc.returncode,0)
        self.assertIn(b"Hosted Windows required",proc.stdout+proc.stderr)

    def test_reject_export_to_a_checkout(self):
        for path in (self.objects/"bad", HERE/"bad-output"):
            with self.assertRaisesRegex(ValueError, "outside Git"):
                build.materialize(self.objects, self.proposal, path)
            self.assertFalse(path.exists())

    def test_wrong_pins_or_identity(self):
        self.prepare(self.harness)
        for key, value in (("GITHUB_TRIGGERING_ACTOR", "other"), ("GITHUB_ACTOR_ID", str(gate.BOT)),
                           ("GITHUB_RUN_ATTEMPT", "0"), ("GITHUB_EVENT_NAME", "push")):
            with patch.dict(self.env, {key: value}):
                self.execute(False)
        with patch.dict(self.event["pull_request"], {"body":"No notice"}):
            self.execute(False, "Missing check-change reason")
        self.prepare(self.harness, reverse=True)
        self.execute(False, "Retest required")

    def test_tampered_bootstrap(self):
        for path in ("docs/extra.md", "gate.py", ".github/ci/windows_policy.py", "test_gate.py"):
            with self.subTest(path=path):
                self.prepare(self.harness | {path:b"altered\n"})
                self.execute(False, "manifest mismatch")
                self.execute(False, "manifest mismatch", "windows_policy")
        self.prepare(self.harness | {build.OLD:b"old\n"})
        self.execute(False, "Unexpected executable workflow")
        self.prepare(self.harness | {"CLAUDE.md":b"other\n"})
        self.execute(False, "Invalid instructions")
        missing = dict(self.harness)
        del missing[".github/CODEOWNERS"]
        self.prepare(missing)
        self.execute(False, "Missing ownership")

    def test_ordinary_and_expired_pin(self):
        self.prepare(self.harness | {"docs/tasks/one.md":b"hello\n"}, initial=False)
        self.execute(match="Verified ordinary")
        self.event["pull_request"]["head"]["ref"]="maintenance/claude-discussion"
        self.execute(False,"Owner maintenance")
        for path in ("new.py", "resume.py", "docs/prepare_controls.py", "tests/AGENTS.md"):
            self.prepare(self.harness | {path:b"new\n"}, initial=False)
            self.execute(False, "owner maintenance")

    def test_only_harmless_change_in_forever(self):
        files = self.forever | {gate.PROOF:gate.PROOF_TEXT}
        self.prepare(files, forever=True)
        self.assertEqual(set(self.workflow["jobs"]), {"baseline","verify"})
        self.assertEqual(self.workflow["jobs"]["verify"]["needs"], ["baseline"])
        self.execute(match="Verified proof")
        script=self.workflow["jobs"]["verify"]["steps"][0]["with"]["script"]
        context=dict(sha=self.env["GITHUB_SHA"],payload=self.event,repo=dict(owner="fixture",repo="fixture"))
        current=dict(self.event["pull_request"],merge_commit_sha=context["sha"])
        data=[context,current]
        runner="""
        const [context,current] = JSON.parse(require('fs').readFileSync(0,'utf8'))
        const verify = async (github, process) => {""" + script + """
        }
        ;(async () => {
          for(const [jobs, pr, ok] of [
            [{baseline:{result:'success'}},current,true],
            [{baseline:{result:'failure'}},current,false],
            [{baseline:{result:'skipped'}},current,false],
            [{},current,false],
            [{baseline:{result:'success'}},{...current,merge_commit_sha:'stale'},false],
            [{baseline:{result:'success'}},{...current,body:'changed'},false]
          ]) {
            let passed=true
            try {await verify({rest:{pulls:{get:async()=>({data:pr})}}},{env:{RESULTS:JSON.stringify(jobs)}})}
            catch {passed=false}
            if(passed!==ok) throw Error('Incorrect proof gate')
          }
        })().catch(()=>{process.exitCode=1})
        """
        subprocess.run(["node","-e",runner],input=json.dumps(data).encode(),check=True,timeout=15)
        for other in ({gate.PROOF:b"different\n"}, {"addon.lua":b"return true\n"}, {"docs/test.md":b"x"}):
            self.prepare(files | other, forever=True)
            self.execute(False,"Only the exact Forever")


if __name__ == "__main__":
    unittest.main(verbosity=2)
