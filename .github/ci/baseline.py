"""Owner-maintained PR checks. Read Git objects, never candidate Python or shell."""
import json
import os
import re
import subprocess
from pathlib import Path

HARNESS = "Hermes-Game-Workshop/hermes-harness"
FOREVER = "Hermes-Game-Workshop/forever"
OWNERS = "* @Brendan12312"
# Changes to these controls need a separate owner maintenance review.
CONTROLS = {
    "agents.md", "claude.md", "codeowners", "docs/codeowners", ".gitattributes",
    "policy.py", "gate.py", "test_gate.py", "test_dispatch_policy.py", "task.json", "handoff.json", "decisions.md",
    "probe.py", "inventory.py", "setup.ps1", "prepare.ps1", "run-setup.cmd", "boundary.cs",
    "stage-retest.ps1", "retest.ps1", "run-retest.cmd", "worker.py", "check_evidence.py",
    "test_retest.py", "test-receipt.ps1", ".gitignore",
    "resume.py", "continuity.py", "check_continuity.py", "test_continuity.py", "processwitness.cs",
    "continuity.ps1", "stage-continuity.ps1", "test-continuity.ps1",
}
CHECK = re.compile(r"(^|[./_-])(tests?|checks?|specs?|verify|lint|ci|fixtures?|coverage|"
                   r"busted|luacheckrc|pytest|conftest|tox|makefile|pyproject)([./_-]|$)", re.I)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def git(directory, *args):
    return subprocess.run(["git", "--no-optional-locks", "-C", directory, *args],
                          check=True, capture_output=True, timeout=20).stdout


def parse_tree(raw):
    """Git's -z format preserves both old paths and unusual names without guessing renames."""
    files = {}
    folded = set()
    require(raw.endswith(b"\0"), "Missing or incomplete tree")
    for record in raw[:-1].split(b"\0"):
        fields, name = record.decode("utf-8").split("\t", 1)
        mode, kind, oid = fields.split()
        require(mode in {"100644", "100755"} and kind == "blob" and
                re.fullmatch("[a-f0-9]{40}", oid), "Unexpected file type or object")
        require(name.isprintable() and "\\" not in name and ":" not in name and
                all(p and not p.endswith((" ", ".")) for p in name.split("/")) and
                name.casefold() not in folded, "Ambiguous path")
        folded.add(name.casefold())
        files[name] = (mode, oid)
    return files


def instructions(agents, adapter, owners):
    require(agents.strip() and "\0" not in agents and len(agents.splitlines()) < 150,
            "AGENTS.md must have content and fewer than 150 lines")
    require(adapter in {"@AGENTS.md", "@AGENTS.md\n", "@AGENTS.md\r\n"},
            "CLAUDE.md must contain just the shared import")
    require(owners in {OWNERS, OWNERS + "\n", OWNERS + "\r\n"},
            "The owner must cover every path including CODEOWNERS")


def protected(path):
    name = path.casefold()
    parts = name.split("/")
    return (name in CONTROLS or name.startswith((".github/", "ci/", ".githooks/"))
            or any(p in {".github", ".git", ".githooks", "agents.md", "claude.md",
                         ".gitattributes", ".gitmodules", "codeowners"} for p in parts)
            or name.startswith("docs/") and name.endswith((".py", ".ps1", ".yml", ".yaml", ".cjs",
                                                            ".js", ".cmd", ".cs", ".proposed")))


def ordinary_paths(before, after):
    """Publication and control code requires the separate owner procedure."""
    for path in before.keys() | after.keys():
        if before.get(path) == after.get(path):
            continue
        require(not protected(path) and
                (path.startswith("docs/tasks/") and path.endswith(".md") or path.startswith("tests/")),
                "This path needs owner maintenance")


def compare(before, after, body):
    changed = {p for p in before.keys() | after.keys() if before.get(p) != after.get(p)}
    # Inspect old names even for a rename out of tests/. A new test alone needs no notice.
    old_checks = [re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", p) for p in changed if p in before]
    if any(protected(p) for p in changed if p in before) or any(map(CHECK.search, old_checks)):
        first = (body or "").partition("\n")[0].removesuffix("\r")
        prefix = "Checks changed — "
        require(first.startswith(prefix) and first.isprintable() and
                any(c.isalnum() for c in first[len(prefix):]),
                "Explain the change on the first PR line with 'Checks changed — '")
    require(not any(protected(p) for p in changed),
            "Protected controls require separate owner maintenance")
    required = {"policy.py", "test_gate.py", "test_dispatch_policy.py", "task.json"}
    require(required <= before.keys() and required <= after.keys(),
            "Missing Windows policy, task or protected tests")


def revisions(repository, event, merge, trusted, candidate, parents):
    require(repository != FOREVER, "Forever requires its own approved checks before activation")
    pr = event["pull_request"]
    require(repository == HARNESS == event["repository"]["full_name"] and
            pr["user"]["id"] == 375829058 and
            pr["head"]["repo"]["id"] == pr["base"]["repo"]["id"] == event["repository"]["id"] and
            pr["base"]["ref"] == "main" and pr["state"] == "open", "Unexpected PR source")
    base, head = pr["base"]["sha"], pr["head"]["sha"]
    require(all(re.fullmatch("[a-f0-9]{40}", s) for s in (base, head, merge)) and
            trusted == base and candidate == merge and parents == [base, head],
            "Merge does not match the requested base and head")
    return base


def main():
    event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_bytes())
    merge = os.environ["GITHUB_SHA"]
    base = revisions(os.environ["GITHUB_REPOSITORY"], event, merge,
                     git("trusted", "rev-parse", "HEAD").decode().strip(),
                     git("candidate", "rev-parse", "HEAD").decode().strip(),
                     git("candidate", "show", "-s", "--format=%P", "HEAD").decode().split())
    before = parse_tree(git("trusted", "ls-tree", "-rz", base))
    after = parse_tree(git("candidate", "ls-tree", "-rz", merge))
    compare(before, after, event["pull_request"]["body"])
    ordinary_paths(before, after)
    for directory, tree in (("trusted", before), ("candidate", after)):
        instructions(*(git(directory, "cat-file", "blob", tree[path][1]).decode("utf-8")
                       for path in ("AGENTS.md", "CLAUDE.md", ".github/CODEOWNERS")))
    print("Validated the base, head, merge, instructions, ownership and protected files.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, TypeError, KeyError, subprocess.SubprocessError, UnicodeError):
        raise SystemExit("Missing or malformed baseline evidence")
    except ValueError as exc:
        raise SystemExit(str(exc))
