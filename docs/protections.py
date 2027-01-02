"""Assess saved settings offline. No network, credentials, mutation or merge logic."""
import json
import re
import sys
from pathlib import Path

OWNER = 286852681
REPOS = {"Hermes-Game-Workshop/hermes-harness", "Hermes-Game-Workshop/forever"}
UPDATE_BYPASS = [{"actor_type": "User", "actor_id": OWNER, "bypass_mode": "always"}]
VERIFY = ".github/workflows/verify.yml"


def verified_execution(repo, pr, reviewed, runs, checks, jobs):
    """Join independently fetched run, check and latest-attempt job records.

    Caller supplies the complete current lists and separately reviewed revisions.
    No permission decision or network mutation is performed here.
    """
    def need(test):
        if not test:
            raise ValueError("Insufficient execution evidence")
    need(repo in REPOS and reviewed["repository"] == repo and pr["state"] == "open")
    for key in ("head", "base", "merge", "workflow_blob"):
        need(re.fullmatch("[a-f0-9]{40}", reviewed[key]) and reviewed[key] == pr[key])
    need(len({pr[k] for k in ("head", "base", "merge")}) == 3 and
         reviewed["number"] == pr["number"] and pr["author_id"] == 375829058)
    need(all(type(reviewed[k]) is int and reviewed[k] > 0 for k in ("run_id", "attempt", "workflow_id")))
    matches = [r for r in runs if r["head_sha"] == pr["head"] and r["path"] == VERIFY]
    need(matches and all(type(r["run_number"]) is int and type(r["run_attempt"]) is int for r in matches))
    matches.sort(key=lambda r: (r["run_number"], r["run_attempt"]), reverse=True)
    run = matches[0]
    need(sum((r["run_number"], r["run_attempt"]) == (run["run_number"], run["run_attempt"])
             for r in matches) == 1)
    need(run["repository"]["full_name"] == repo == run["head_repository"]["full_name"]
         and run["event"] == "pull_request" and run["workflow_id"] == reviewed["workflow_id"]
         and run["id"] == reviewed["run_id"] and run["run_attempt"] == reviewed["attempt"]
         and run["status"] == "completed" and run["conclusion"] == "success")
    need(any(p["number"] == pr["number"] and p["base"]["ref"] == "main" and
             p["base"]["sha"] == pr["base"] and p["head"]["sha"] == pr["head"]
             for p in run["pull_requests"]))
    results = [c for c in checks if c["name"] == "verify" and c["head_sha"] == pr["head"]]
    need(results and all(type(c["id"]) is int and c["app"]["id"] == 15368 for c in results))
    need(len({c["id"] for c in results}) == len(results))
    last = max(results, key=lambda c: c["id"])
    need(last["conclusion"] == "success" and last["status"] == "completed")
    expected = {"baseline", "verify"}
    if repo.endswith("/hermes-harness"):
        expected.add("windows_policy")
    need(len(jobs) == len(expected) and {j["name"] for j in jobs} == expected)
    stamp = f"Proof {pr['base']} {pr['head']} {pr['merge']} {run['id']} {run['run_attempt']}"
    for job in jobs:
        need(job["run_id"] == run["id"] and job.get("run_attempt", run["run_attempt"]) == run["run_attempt"]
             and job["head_sha"] == pr["head"] and job["status"] == "completed"
             and job["conclusion"] == "success")
        steps = [step for step in job["steps"] if step["name"] == stamp]
        need(len(steps) == 1 and steps[0]["status"] == "completed" and steps[0]["conclusion"] == "success")
        if job["name"] == "verify":
            need(job["check_run_url"] == f"https://api.github.com/repos/{repo}/check-runs/{last['id']}")
    return run["id"], run["run_attempt"]


def review_rules(rules):
    errors = []
    if not {"non_fast_forward", "deletion"} <= rules.keys():
        errors.append("Missing deletion or force-push block in the review ruleset")
    p = rules.get("pull_request", {})
    count = p.get("required_approving_review_count")
    dismissal = p.get("dismissal_restriction", {})
    if p.get("require_last_push_approval") is True:
        errors.append("The owner cannot both push the maintenance revision and satisfy last-push approval")
    if not (type(count) is int and count >= 1 and p.get("require_code_owner_review") is True and
            p.get("dismiss_stale_reviews_on_push") is True and dismissal.get("enabled") is True and
            dismissal.get("allowed_actors") == [{"id": OWNER, "type": "User"}]):
        errors.append("Owner review, stale dismissal or restricted dismissal is incomplete")
    status = rules.get("required_status_checks", {})
    checks = [c for c in status.get("required_status_checks", []) if c["context"] == "verify"]
    if not (status.get("strict_required_status_checks_policy") is True and
            len(checks) == 1 and checks[0].get("integration_id") == 15368):
        errors.append("Expected strict verify from GitHub Actions app 15368")
    tools = rules.get("code_scanning", {}).get("code_scanning_tools", [])
    if not any(t["tool"] == "CodeQL" and
               t["alerts_threshold"] in {"errors", "errors_and_warnings", "all"} and
               t["security_alerts_threshold"] in {"high_or_higher", "medium_or_higher", "all"}
               for t in tools):
        errors.append("CodeQL thresholds are missing or too weak")
    return errors


def inspect(snapshot):
    errors = []
    if snapshot["repository"] not in REPOS or snapshot["visibility"] != "public":
        errors.append("Unexpected repository or visibility")
    main = [b for b in snapshot["branches"] if b["name"] == "main"]
    if len(main) != 1 or main[0]["protected"] is not True or not re.fullmatch("[a-f0-9]{40}", main[0]["sha"]):
        errors.append("Protected main is missing. Empty repositories need owner bootstrap")
    paths = snapshot["main_paths"]
    if not isinstance(paths, list):
        raise ValueError("Missing path list")
    if ".github/CODEOWNERS" not in paths:
        errors.append("No .github/CODEOWNERS on main")
    elif snapshot.get("main_codeowners") not in {"* @Brendan12312", "* @Brendan12312\n", "* @Brendan12312\r\n"}:
        errors.append("All-path ownership content missing or incorrect")
    if ".github/workflows/verify.yml" not in paths:
        errors.append("Proposed verify workflow missing on main")

    layers = {}
    for item in snapshot["rulesets"]:
        if (item["target"] != "branch" or item["enforcement"] != "active" or
                item["conditions"]["ref_name"] != {"include": ["refs/heads/main"], "exclude": []}):
            continue
        rules = {r["type"]: r.get("parameters", {}) for r in item["rules"]}
        layer = "updates" if "update" in rules else "reviews"
        if type(item["id"]) is not int or len(rules) != len(item["rules"]) or layer in layers:
            errors.append("Ambiguous rules. Inspect overlapping layers")
        layers[layer] = item["id"]
        expected = UPDATE_BYPASS if layer == "updates" else []
        if "bypass_actors" not in item:
            errors.append(f"{layer} bypass actors unknown")
        elif item["bypass_actors"] != expected:
            errors.append(f"Unexpected {layer} bypass actors")
        if layer == "reviews":
            errors.extend(review_rules(rules))
        elif "creation" not in rules:
            errors.append("Missing creation restriction")
    if len(set(layers.values())) != 2:
        errors.append("Separate active review and update rulesets required")

    open_prs = [pr for pr in snapshot["prs"] if pr["state"] == "open"]
    if not open_prs:
        errors.append("No open request to inspect")
    for pr in open_prs:
        found = [c for c in pr["checks"] if c["name"] == "verify"]
        if len(found) > 1:
            ids = [c.get("id") for c in found]
            if (all(type(n) is int and n > 0 for n in ids) and len(set(ids)) == len(ids) and
                    all(c.get("app", {}).get("id") == 15368 and c.get("head_sha") == pr["head"]
                        for c in found)):
                found = [max(found, key=lambda c: c["id"])]
        if not (len(main) == 1 and pr["base"] == main[0]["sha"] and
                re.fullmatch("[a-f0-9]{40}", pr["head"]) and len(found) == 1 and
                found[0].get("head_sha") == pr["head"] and found[0].get("app", {}).get("id") == 15368 and
                found[0].get("status") == "completed" and found[0].get("conclusion") == "success"):
            number = pr.get("number")
            label = f"PR {number}" if type(number) is int else "An open PR"
            errors.append(label + " lacks a current successful Actions verify observation")
    return errors


def main(files):
    if not files:
        raise SystemExit("Supply a saved settings snapshot")
    incomplete = False
    for index, path in enumerate(files, 1):
        try:
            errors = inspect(json.loads(Path(path).read_bytes()))
        except (AttributeError, KeyError, OSError, TypeError, ValueError):
            errors = ["Unreadable or malformed snapshot"]
        print(f"Snapshot {index}")
        for error in errors:
            print(" -", error)
        if not errors:
            print("Expected settings and check metadata present. Live enforcement remains unproved.")
        incomplete |= bool(errors)
    return int(incomplete)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
