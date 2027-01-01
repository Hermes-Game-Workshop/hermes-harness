"""Trusted workflow source. The offline assembler supplies immutable pins."""
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
import sys

HARNESS = "Hermes-Game-Workshop/hermes-harness"
FOREVER = "Hermes-Game-Workshop/forever"
IDS = {HARNESS: 1518873128, FOREVER: 1518998629}
OWNER = 286852681
BOT = 375829058
WORKFLOW = ".github/workflows/verify.yml"
PROOF = "docs/owner-proof.md"
PROOF_TEXT = b"Owner-only merge verification.\n"
INSTRUCTIONS = {"AGENTS.md", "CLAUDE.md", ".github/CODEOWNERS"}


def require(value, message):
    if not value:
        raise ValueError(message)


def checked_sha(value):
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{40}", value) is not None


def manifest(tree):
    """The owner independently checks the excluded workflow blob before any push."""
    entries = sorted((name, mode, oid) for name, (mode, oid) in tree.items() if name != WORKFLOW)
    return sha256(json.dumps(entries, ensure_ascii=True, separators=(",", ":")).encode()).hexdigest()


def git(directory, *args):
    return subprocess.run(["git", "--no-optional-locks", "--no-replace-objects", "-C", directory, *args],
                          capture_output=True, check=True, timeout=30).stdout


def tree(directory):
    result, folded = {}, set()
    raw = git(directory, "ls-tree", "-rz", "HEAD")
    require(raw.endswith(b"\x00"), "Missing Git tree")
    for record in raw[:-1].split(b"\0"):
        header, name = record.decode("utf8").split("\t", 1)
        mode, kind, oid = header.split()
        require(mode in ("100644", "100755") and kind == "blob" and checked_sha(oid), "Unsafe entry")
        require(name.isprintable() and "\\" not in name and ":" not in name and
                all(n and not n.endswith((" ", ".")) for n in name.split("/")) and
                name.casefold() not in folded, "Ambiguous entry")
        result[name] = (mode, oid)
        folded.add(name.casefold())
    return result


def instructions(directory, files):
    require(INSTRUCTIONS <= files.keys(), "Missing ownership or instructions")
    def text(name):
        return git(directory, "cat-file", "blob", files[name][1]).decode("utf8")
    rules = text("AGENTS.md")
    require(rules.strip() and "\0" not in rules and len(rules.splitlines()) < 150 and
            text("CLAUDE.md") in ("@AGENTS.md", "@AGENTS.md\n", "@AGENTS.md\r\n") and
            text(".github/CODEOWNERS") in ("* @Brendan12312", "* @Brendan12312\n", "* @Brendan12312\r\n"),
            "Invalid instructions or ownership")


def attest(pins, event, environ):
    repo = pins["repo"]
    pr = event["pull_request"]
    base, head, merge = pr["base"]["sha"], pr["head"]["sha"], environ["GITHUB_SHA"]
    require(environ["GITHUB_EVENT_NAME"] == "pull_request" and
            environ["GITHUB_REPOSITORY"] == event["repository"]["full_name"] == repo and
            event["repository"]["id"] == pr["head"]["repo"]["id"] ==
            pr["base"]["repo"]["id"] == IDS[repo] and event["repository"]["private"] is False and
            pr["user"]["id"] == BOT and pr["state"] == "open" and pr["draft"] is False and
            pr["base"]["ref"] == "main",
            "Wrong repository, identity or target")
    require(all(checked_sha(x) for x in (base, head, merge)) and len({base, head, merge}) == 3 and
            git("trusted", "rev-parse", "HEAD").decode().strip() == base and
            git("candidate", "rev-parse", "HEAD").decode().strip() == merge and
            git("candidate", "show", "-s", "--format=%P", "HEAD").decode().split() == [base, head],
            "Base, head or merge changed. Retest required.")
    before, after = tree("trusted"), tree("candidate")
    require({p for p in after if p.casefold().startswith(".github/workflows/")} == {WORKFLOW}
            and after[WORKFLOW][0] == "100644", "Unexpected executable workflow")
    instructions("candidate", after)
    if repo == HARNESS and base == pins["base"]:
        require(set(before) == {"README.md"} and after.get("README.md") == before["README.md"],
                "Initial base changed")
        # A branch name alone never authorizes a control change.
        require(pr["number"] == 2 and pr["head"]["ref"] == "maintenance/claude-discussion" and
                environ["GITHUB_ACTOR_ID"] == str(OWNER) and event["sender"]["id"] == OWNER and
                re.fullmatch("[1-9][0-9]*", environ["GITHUB_RUN_ATTEMPT"]) and
                environ["GITHUB_TRIGGERING_ACTOR"] == environ["GITHUB_ACTOR"] and
                event["action"] in ("synchronize", "edited", "ready_for_review", "reopened"),
                "Owner maintenance event required")
        first = (pr.get("body") or "").split("\n", 1)[0].removesuffix("\r")
        require(first.startswith("Checks changed — ") and first.isprintable() and
                any(c.isalnum() for c in first[len("Checks changed — "):]), "Missing check-change reason")
        parents = git("candidate", "show", "-s", "--format=%P", head).decode().split()
        require(parents == [pins["maintenance"], pins["windows"]] and
                git("candidate", "rev-parse", head + "^{tree}") == git("candidate", "rev-parse", "HEAD^{tree}"),
                "Wrong maintenance parents or tree")
        require({"policy.py", "task.json", "test_gate.py", "test_dispatch_policy.py",
                 ".github/ci/baseline.py", ".github/ci/windows_policy.py"} <= after.keys() and
                manifest(after) == pins["digest"], "Owner manifest mismatch")
        return "initial"

    instructions("trusted", before)
    require(before.get(WORKFLOW) == after[WORKFLOW] and
            pr["head"]["ref"].startswith("task/"), "Owner maintenance or fresh task needed")
    if repo == FOREVER:
        require(manifest(before) == pins["digest"] and PROOF not in before and
                set(after) == set(before) | {PROOF} and all(after[k] == v for k, v in before.items()) and
                after[PROOF][0] == "100644" and
                git("candidate", "cat-file", "blob", after[PROOF][1]) == PROOF_TEXT,
                "Only the exact Forever permission check is admitted")
        return "proof"
    return "ordinary"


def run(pins, job):
    event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_bytes())
    mode = attest(pins, event, os.environ)
    require(job == "baseline" or (job == "windows_policy" and pins["repo"] == HARNESS),
            "Unknown check")
    if mode == "ordinary" or (mode == "initial" and job == "windows_policy"):
        # Only a trusted base or a fully pinned initial tree can supply the script.
        location = "trusted" if mode == "ordinary" else "candidate"
        script = git(location, "cat-file", "blob", "HEAD:.github/ci/" + job + ".py")
        subprocess.run([sys.executable, "-I", "-S", "-B", "-"], input=script, check=True, timeout=170)
    print("Verified", mode, job, "on", os.environ["GITHUB_SHA"])
