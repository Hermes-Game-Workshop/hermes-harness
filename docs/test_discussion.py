"""Run only from a trusted review copy. Executes its inline JavaScript with fake services."""
import json
from pathlib import Path
import subprocess

import yaml

ROOT = Path(__file__).resolve().parent


def check():
    jobs = yaml.safe_load((ROOT / "claude-discussion.yml").read_bytes())["jobs"]
    reserve, discuss, reply = (jobs[n] for n in ("reserve", "discuss", "reply"))
    steps = discuss["steps"]
    ids = {s.get("id"): s for s in steps if "id" in s}
    claude = ids["claude"]
    args = claude["with"]["claude_args"]
    expected = "anthropics/claude-code-action/base-action@b4703608000d30d6a111cd21abd87d051ab75da9"
    if (claude["uses"] != expected or discuss["environment"] != "claude-discussion" or
            discuss["permissions"] != {"contents": "read", "issues": "read", "pull-requests": "read"} or
            any("checkout" in step.get("uses", "") for job in jobs.values() for step in job["steps"]) or
            "prompt" in claude["with"] or "github_token" in claude["with"] or
            claude["with"]["prompt_file"] != "${{ runner.temp }}/workshop-evidence/review.txt" or
            claude["with"]["show_full_output"] != "false" or "--json-schema" in args or
            not all(flag in args for flag in ("--tools= ", "--permission-mode dontAsk",
                    "--strict-mcp-config", "--disallowedTools 'mcp__*'", "--disable-slash-commands"))):
        raise ValueError("Unexpected action, input path, permissions or tool configuration")
    fresh = next(s for s in steps if s.get("name") == "Check freshness before inference")
    if not steps.index(ids["evidence"]) < steps.index(fresh) < steps.index(claude) < steps.index(ids["position"]):
        raise ValueError("Unexpected review sequence")
    for fixture, parts in [
        ("test-rounds.cjs", [reserve["steps"][0], fresh, reply["steps"][0]]),
        ("test-evidence.cjs", [ids["evidence"], ids["position"]]),
    ]:
        scripts = [part["with"]["script"] for part in parts]
        subprocess.run(["node", str(ROOT / fixture)], input=json.dumps(scripts).encode(),
                       check=True, timeout=20)


if __name__ == "__main__":
    check()
