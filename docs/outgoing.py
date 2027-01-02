"""Inert Step 2 check. Scan a trusted local mirror. Never fetch, approve or push."""
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess


HERE = Path(__file__).resolve().parent
PIN = "17157e2ee8b76fc8b1d8bee607a250e34b8a8023c8bc81822d4b5ee4d78fcb7c"
REPOS = {"Hermes-Game-Workshop/hermes-harness", "Hermes-Game-Workshop/forever"}
PRIVATE = re.compile(
    r"(?i)([a-z]:[\\/]+users[\\/]|/ho" r"me/[^/]+/|/us" r"ers/[^/]+/|S-1-5-21-\d{6,}-|"
    r"Player-\d+-[a-f0-9]{6,}|(?:guildname|realmname|charactername)\s*=|"
    r"\d+/\d+ .* (?:SPELL|SWING)_|[\w.+-]+@(?!(?:users\.noreply\.)?github\.com\b)[\w.-]+\.\w{2,}\b)")
PRIVATE_FILE = re.compile(
    r"(?i)(^|/)(?:\.env.*|.*\.(?:zip|log|pem|key|pfx)|local\.json|auth\.json|"
    r"account\.json|retest\.local\.json|pending\.json|results\.json|scope\.txt|projects\.md|final_design\.md|step1_report\.md|"
    r"owner_actions\.md|handoff\.md|savedvariables|wtf|logs)(?:/|$)")
OID = re.compile("[0-9a-f]{40}")
# Reject credential prefixes even for deterministic examples a scanner may exempt.
KEY_SHAPE = re.compile(r"(?i)(?:gh[pousr]_[a-z0-9]{15,}|github_pat_[a-z0-9_]{10,}|"
                       r"sk-ant-[a-z0-9_-]{12,}|-----BEGIN [^\n]*PRIVATE " r"KEY-----)")


class Stop(Exception):
    """A failed or incomplete scan must never produce a positive receipt."""


def require(ok, reason):
    if not ok:
        raise Stop(reason)


def environment():
    return {"SystemRoot": os.environ["SystemRoot"], "GIT_TERMINAL_PROMPT": "0",
            "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_NO_REPLACE_OBJECTS": "1", "GIT_NO_LAZY_FETCH": "1"}


def gitleaks(data, scanner):
    require(scanner.is_absolute() and scanner.is_file() and not scanner.is_symlink(),
            "Missing trusted scanner")
    require(not any((HERE / name).exists() for name in (".gitleaksignore", ".gitleaks.toml")),
            "Unexpected scanner override")
    require(sha256(scanner.read_bytes()).hexdigest() == PIN, "Unverified scanner")
    process = subprocess.run([scanner, "stdin", "--no-banner", "--no-color", "--redact=100",
                              "--ignore-gitleaks-allow", "--report-format=json", "--report-path=-"],
                             cwd=HERE, input=data, capture_output=True, env=environment(), timeout=45)
    require(process.returncode == 0 and json.loads(process.stdout) == [],
            "Gitleaks finding or scanner error")


def scan(data, scanner, denied_terms):
    require(b"\x00" not in data, "Non-text content needs separate review")
    text = data.decode("utf-8", "strict")
    require(not PRIVATE.search(text) and all(s.casefold() not in text.casefold() for s in denied_terms),
            "Private indicator detected")
    gitleaks(data, scanner)
    require(not KEY_SHAPE.search(text), "Credential shape caught after Gitleaks")


def repository(mirror, git_exe):
    """Use a trusted, complete, local bare mirror outside any candidate checkout."""
    require(git_exe.is_absolute() and git_exe.is_file() and mirror.is_absolute(), "Use trusted paths")

    def git(*args):
        return subprocess.run([git_exe, "--no-optional-locks", "--git-dir", mirror, *args],
                              cwd=HERE, env=environment(), check=True, timeout=30,
                              capture_output=True).stdout

    require(git("rev-parse", "--is-bare-repository").strip() == b"true" and
            git("rev-parse", "--is-shallow-repository").strip() == b"false", "Incomplete mirror")
    return git


def tree(git, revision):
    items = {}
    names = set()
    for raw in git("ls-tree", "-rz", revision).split(b"\0"):
        if not raw:
            continue
        header, path = raw.decode("utf-8").split("\t", 1)
        mode, kind, blob = header.split()
        require(kind == "blob" and OID.fullmatch(blob) and mode in ("100644", "100755"),
                "Unexpected Git entry")
        require(path.isprintable() and not any(c in path for c in ":\\") and
                all(p and not p.endswith((" ", ".")) for p in path.split("/")) and
                path.casefold() not in names, "Ambiguous file name")
        items[path] = mode, blob
        names.add(path.casefold())
    return items


def audit(git, base, head, paths, check):
    """Inspect every intermediate tree. A later deletion cannot erase a violation."""
    require(OID.fullmatch(base) and OID.fullmatch(head), "Use full immutable commits")
    git("merge-base", "--is-ancestor", base, head)
    commits = git("rev-list", "--topo-order", "--reverse", base + ".." + head).decode().splitlines()
    require(commits and commits[-1] == head and all(OID.fullmatch(c) for c in commits), "Missing history")
    before, seen = tree(git, base), set()
    for commit in commits:
        after = tree(git, commit)
        changed = sorted(p for p in before.keys() | after.keys() if before.get(p) != after.get(p))
        require(all(p in paths and not PRIVATE_FILE.search(p) for p in changed), "Outside public files")
        check(git("cat-file", "commit", commit) + b"\n" + "\n".join(changed).encode())
        for path in changed:
            if path in after and after[path][1] not in seen:
                blob = after[path][1]
                check(git("cat-file", "blob", blob))
                seen.add(blob)
    return len(commits), len(seen)


def inspect(mirror, approved, proposal, *, git_exe, scanner, denied_terms):
    """The caller must authenticate the task record, bind the mirror and review public topics."""
    repo = approved["repository"]
    require(repo in REPOS and proposal["repository"] == repo and approved["approved"] is True and
            approved["base"] == proposal["base"] and approved["branch"] == proposal["branch"] and
            proposal["branch"].startswith("task/"), "Unapproved task or revision")
    require(isinstance(approved["paths"], list) and approved["paths"] and
            all(type(p) is str and p for p in approved["paths"]), "Missing scope")
    fields = [proposal[k] for k in ("branch", "title", "body")]
    require(all(type(s) is str and s.strip() for s in fields), "Incomplete public text")
    require(isinstance(denied_terms, (tuple, list)) and denied_terms and
            all(isinstance(s, str) and s.strip() for s in denied_terms), "Missing private terms")

    def check(data):
        scan(data, scanner, denied_terms)

    check("\n".join(fields).encode())
    git = repository(mirror, git_exe)
    counts = audit(git, approved["base"], proposal["head"], set(approved["paths"]), check)
    return dict(repository=repo, head=proposal["head"], commits=counts[0], versions=counts[1],
                result="Automated content scan only. No permission to publish.")
