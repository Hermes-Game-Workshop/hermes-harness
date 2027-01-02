"""Materialize review trees from committed Git objects. No ref writes, checkouts or pushes."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import first_check as gate
from baseline import parse_tree, require

OLD = ".github/workflows/claude-discussion.yml"
MAINTENANCE_PATHS = {"docs/" + name for name in (
    "README.md", "baseline.py", "protections.py", "first_check.py", "prepare_controls.py",
    "test_maintenance.py", "MAINTENANCE.md")}
BASE = "24a063cc9cc658477062b03a3aa87e9b6f8d874c"
WINDOWS = "a71f568449295f9baf9843bd055f506112131263"
PREP = "5286d1f245a4df761236b2820811dbd02711c202"


def git(repo, *args, data=None, index=None):
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
    env.update(GIT_NO_REPLACE_OBJECTS="1", GIT_NO_LAZY_FETCH="1", GIT_TERMINAL_PROMPT="0",
               GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
    if index:
        env["GIT_INDEX_FILE"] = str(index)
    return subprocess.run(["git", "--no-optional-locks", "-C", repo, *args], input=data,
                          check=True, capture_output=True, env=env, timeout=30).stdout


def get_tree(repo, commit):
    require(gate.checked_sha(commit), "Full commit required")
    entries = parse_tree(git(repo, "ls-tree", "-rz", commit))
    for name, (mode, _) in entries.items():
        require(mode == "100644" and all(p.casefold() != ".git" for p in name.split("/")),
                "Unexpected bootstrap entry")
    return {name: git(repo, "cat-file", "blob", oid) for name, (_, oid) in entries.items()}


def blob(data):
    return hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()


def index_for(files):
    return {name: ("100644", blob(data)) for name, data in files.items()}


def replace_once(text, old, new):
    require(text.count(old) == 1, "Unexpected template layout")
    return text.replace(old, new, 1)


def render(docs, pins):
    """Use only a reviewed template and trusted source. Never splice PR values into code."""
    text = docs["docs/verify.yml"].decode("utf8")
    guard = docs["docs/first_check.py"].decode("utf8")
    require(guard == (HERE/"first_check.py").read_text(encoding="utf8") and
            "$" + "{{" not in guard and "\nPY\n" not in guard and "\n'@" not in guard,
            "Review source mismatch or unsafe interpolation")
    text = replace_once(text, text.splitlines()[0], "# Owner-maintained verification. Rebuild only from reviewed inputs.")
    text = replace_once(text, "fetch-depth: 2", "fetch-depth: 3")
    jobs = ["baseline", "windows_policy"]
    if pins["repo"] == gate.FOREVER:
        start, end = text.index("\n  windows_policy:"), text.index("\n  verify:")
        text = text[:start] + text[end:]
        text = replace_once(text, "Verify harness", "Verify Forever permission proof")
        text = replace_once(text, "needs: [baseline, windows_policy]", "needs: [baseline]")
        text = replace_once(text, "['baseline', 'windows_policy']", "['baseline']")
        jobs = ["baseline"]
    else:
        text = replace_once(text, "          path: candidate\n          persist-credentials:",
                            "          path: candidate\n          fetch-depth: 3\n          persist-credentials:")
    # A check name alone cannot tie a result to its tested tree or attempt.
    evidence = ("Proof ${{ github.event.pull_request.base.sha }} ${{ github.event.pull_request.head.sha }} "
                "${{ github.sha }} ${{ github.run_id }} ${{ github.run_attempt }}")
    names = {"baseline":"Compare the exact merge and trusted base",
             "windows_policy":"Exercise policy with synthetic requests on hosted Windows",
             "verify":"Require complete results and the current proposal"}
    for label in [*jobs, "verify"]:
        text = replace_once(text, "      - name: " + names[label], "      - name: " + evidence)
    for job in jobs:
        python = "python3 -I -B" if job == "baseline" else "python -I -S -B"
        header = ("python3 -I -S -B - <<'PY'" if job == "baseline" else
                  "$OutputEncoding = [Text.UTF8Encoding]::new($false)\n@'")
        trailer = ("PY" if job == "baseline" else
                   "'@ | python -X utf8 -I -S -B -\nif ($LASTEXITCODE) { exit $LASTEXITCODE }")
        supplied = json.dumps(pins, sort_keys=True, separators=(",", ":"))
        require(all(gate.checked_sha(v) for k, v in pins.items() if k in ("base", "maintenance", "windows"))
                and pins["repo"] in gate.IDS and len(pins["digest"]) == 64 and
                all(c in "0123456789abcdef" for c in pins["digest"]), "Invalid pin")
        script = "\n".join([header, guard, f'run({supplied}, "{job}")', trailer])
        block = "\n".join("          " + ln if ln else "" for ln in script.splitlines())
        text = replace_once(text, f"        run: {python} trusted/.github/ci/{job}.py",
                            "        run: |\n" + block)
    return text.encode("utf8")


def maintenance_sources(first, second):
    """Account for an identical Windows document in a replay from the combined tree."""
    name = "docs/step-1.md"
    if name not in second:
        return second
    require(first.get(name) == second[name] and
            blob(second[name]) == "39ca561a0d971a264c3032dde0fa82519226a9c9",
            "Shared Windows documentation is different")
    # Always take this byte-identical path from the original Windows parent.
    return {k:v for k,v in second.items() if k != name}


def assemble(repo, maintenance):
    """Exact owner proposal for the existing README-only base. No other base is assumed."""
    require(gate.checked_sha(maintenance), "Invalid maintenance revision")
    for source in (WINDOWS, maintenance):
        git(repo, "merge-base", "--is-ancestor", BASE, source)
    git(repo, "merge-base", "--is-ancestor", PREP, maintenance)
    base, first, second = [get_tree(repo, ref) for ref in (BASE, WINDOWS, maintenance)]
    second = maintenance_sources(first, second)
    prepared = get_tree(repo, PREP)
    changed = {path for path in prepared.keys() | second.keys() if prepared.get(path) != second.get(path)}
    require(changed <= MAINTENANCE_PATHS and prepared.keys() <= second.keys(), "Unexpected maintenance input")
    require(set(base) == {"README.md"} and first.keys() & second.keys() == base.keys() and
            base["README.md"] == first["README.md"] == second["README.md"], "Base or overlapping file changed")
    require({p for p in second if p.casefold().startswith(".github/")} == {OLD} and
            not any(p.casefold().startswith(".github/") for p in first) and
            second[OLD] == git(repo, "cat-file", "blob", PREP + ":" + OLD), "Unexpected workflow source")
    for path in MAINTENANCE_PATHS | {"docs/windows_policy.py", "docs/verify.yml", "docs/CODEOWNERS.proposed"}:
        require(second[path] == (HERE/path.split("/")[1]).read_bytes().replace(b"\r\n", b"\n"),
                "Use reviewed files from the exact maintenance revision")
    shared = {k: second[k] for k in ("AGENTS.md", "CLAUDE.md")}
    shared[".github/CODEOWNERS"] = second["docs/CODEOWNERS.proposed"]
    rules = shared["AGENTS.md"].decode()
    require(0 < len(rules.splitlines()) < 150 and shared["CLAUDE.md"] == b"@AGENTS.md\n" and
            shared[".github/CODEOWNERS"] == b"* @Brendan12312\n", "Invalid ownership or instructions")
    harness = {**first, **second, **shared}
    del harness[OLD]  # This prospective tree never activates the previous workflow.
    for name in ("windows_policy.py", "baseline.py"):
        harness[".github/ci/" + name] = second["docs/" + name]
    forever = {**shared, "README.md": b"# Forever\n\nOnly the owner-control proof is enabled.\n"}
    forever["AGENTS.md"] = ("# Forever\n\nKeep original projects and private records outside Git. "
                            "Only the harmless permission proof is in scope.\n\n## Authority" +
                            rules.split("## Authority", 1)[1]).encode()
    for name, files in ((gate.HARNESS, harness), (gate.FOREVER, forever)):
        pins = {"repo": name, "digest": gate.manifest(index_for(files))}
        if name == gate.HARNESS:
            pins.update(base=BASE, windows=WINDOWS, maintenance=maintenance)
        files[gate.WORKFLOW] = render(second, pins)
    return harness, forever


def build_tree(objects, files):
    """Build a Git tree using an isolated object database and a temporary index."""
    entries = []
    for path, data in files.items():
        oid = git(objects, "hash-object", "-w", "--no-filters", "--stdin", data=data).decode().strip()
        require(oid == blob(data), "Git object mismatch")
        entries.append(f"100644 {oid}\t{path}\0".encode())
    with tempfile.TemporaryDirectory(dir=objects) as temp:
        index = Path(temp).resolve()/"index"
        git(objects, "update-index", "--add", "-z", "--index-info", data=b"".join(entries), index=index)
        tree = git(objects, "write-tree", index=index).decode().strip()
    require(get_tree(objects, tree) == files, "Final tree mismatch")
    return tree


def materialize(repo, maintenance, destination):
    destination = destination.resolve()
    require(not destination.is_relative_to(repo.resolve()) and
            not any((p/".git").exists() or ((p/"HEAD").is_file() and (p/"objects").is_dir())
                    for p in destination.parents), "Keep the proposal outside Git")
    require(not destination.exists(), "Use a new output directory")
    proposals = assemble(repo, maintenance)
    destination.mkdir()
    objects = destination/"objects.git"
    git(destination, "init", "--bare", "--object-format=sha1", "--quiet", str(objects))
    result = {"base": BASE, "windows": WINDOWS, "maintenance": maintenance}
    for label, files in zip(("hermes-harness", "forever"), proposals):
        require(len(files) == len({f.casefold() for f in files}), "Ambiguous output paths")
        marker = {"tree": build_tree(objects, files), "workflow": blob(files[gate.WORKFLOW]),
                  "manifest": gate.manifest(index_for(files)), "files": {}}
        for name, data in sorted(files.items()):
            path = destination/label/name
            require(path.resolve().is_relative_to(destination/label) and path.resolve() == path, "Unsafe path")
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as f:
                f.write(data)
            marker["files"][name] = blob(data)
        result[label] = marker
    (destination/"evidence.json").write_text(json.dumps(result, indent=2), encoding="utf8")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Prepare inert owner-review trees outside GitHub.")
    parser.add_argument("repository", type=Path)
    parser.add_argument("maintenance")
    parser.add_argument("output", type=Path)
    arguments = parser.parse_args()
    evidence = materialize(arguments.repository, arguments.maintenance, arguments.output)
    for label in ("hermes-harness", "forever"):
        print(label, evidence[label]["tree"], evidence[label]["workflow"])
    print("Local proposals only. No approval, push, deployment or merge.")
