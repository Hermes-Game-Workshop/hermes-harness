"""Check the complete job and check-run records from one reviewed PR revision."""
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from protections import verified_execution

REPO = "Hermes-Game-Workshop/hermes-harness"
LANG = {"actions":"actions", "python":"python", "javascript":"javascript-typescript", "csharp":"csharp"}
PRIMARY = {"verify", "baseline", "windows_policy"}


def need(value):
    if not value:
        raise ValueError("Missing, failed, skipped or stale hosted evidence")


def verified(pr, expected, runs, checks, jobs):
    """Caller fetches all pages and independently checks both workflow objects."""
    scan = expected["codeql_blob"]
    need(re.fullmatch(r"[a-f0-9]{40}",scan) and scan == pr["codeql_blob"])
    attempt = expected["attempt"]
    run_id = expected["run_id"]
    run = [v for v in runs if v["id"]==run_id and v["run_attempt"]==attempt]
    need(len(run)==1 and run[0]["event"]=="pull_request")
    if pr["number"]==2:
        need(run[0]["actor"]["id"] == run[0]["triggering_actor"]["id"] == 286852681)
    need(len(jobs)==7 and len({j["id"] for j in jobs})==7)
    need(len({j["check_run_url"] for j in jobs})==7)
    primary, seen = [], set()
    for j in jobs:
        need(j["run_id"]==run_id and j["run_attempt"]==attempt and j["head_sha"]==expected["head"]
             and j["status"]=="completed" and j["conclusion"]=="success")
        check = [c for c in checks if j["check_run_url"]==
                 "https://api.github.com/repos/"+REPO+"/check-runs/"+str(c["id"])]
        need(len(check)==1 and check[0]["app"]["id"]==15368 and check[0]["head_sha"]==expected["head"]
             and check[0]["status"]=="completed" and check[0]["conclusion"]=="success")
        if j["name"] in PRIMARY:
            primary.append(j)
            continue
        match=re.fullmatch(r"codeql / scan-(actions|python|javascript|csharp)",j["name"])
        need(match and match[1] not in seen)
        seen.add(match[1])
        lang=LANG[match[1]]
        stamp=f"Scan {lang} pull_request {expected['merge']} {run_id} {attempt}"
        for label in ("Checkout tested revision","Initialize "+lang,"Analyze "+lang,stamp):
            step=[s for s in j["steps"] if s["name"]==label]
            need(len(step)==1 and step[0]["status"]=="completed" and step[0]["conclusion"]=="success")
    need(seen==set(LANG) and {j["name"] for j in primary}==PRIMARY)
    return verified_execution(REPO,pr,expected,runs,checks,primary)
