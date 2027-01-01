# Step 2 · review record

**Current procedure.** Start with [CodeQL verification](codeql/README.md). The owner removed the old executable discussion workflow and published the initial verifier on the maintenance branch. The earlier proposal and setup notes below are historical. Keep the Claude draft inactive.

**Inactive proposal.** Files here have no authority to start a workflow, review a change or merge it. The checks need an independently reviewed base. Changes to the active workflows and the controls they invoke belong to separate owner maintenance.

**Do not merge this branch as it stands.** The existing file under .github/workflows would activate the earlier diff-only workflow on main. The initial owner proposal omits that workflow. The earlier discussion notes describe the superseded approach. The full-source discussion draft stays inactive until separate owner maintenance.

Start with [First trusted checks](MAINTENANCE.md). The generated maintenance proposal leaves the discussion workflow inactive and includes a narrow first-run check. Keep the generated outputs and ownership evidence private.

## What the draft would check

| Draft | Intended location after separate owner maintenance | Purpose |
| --- | --- | --- |
| [`CODEOWNERS.proposed`](CODEOWNERS.proposed) | `.github/CODEOWNERS` in each repository | Assign every path, including this file, to the owner. GitHub [uses the base branch](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/about-code-owners). |
| [Discussion workflow](claude-discussion.yml) | `.github/workflows/claude-discussion.yml` in the harness | Give Claude the complete public source at the requested revision as text. A separate trusted job posts the answer. |
| [Verification template](verify.yml) | Input for the [offline assembler](prepare_controls.py) | Generate the exact workflow separately for each repository. The harness template alone cannot seed a trusted base. |
| [Base checks](baseline.py) | `.github/ci/baseline.py` in the harness | Check the two merge parents, read whole Git objects, validate both instruction files and ownership, compare old and new file modes and contents. |
| [Windows policy checks](windows_policy.py) | `.github/ci/windows_policy.py` in the harness | Run 38 synthetic cases against the unchanged policy blob on hosted Windows. No real account, installation, private path or subscription is needed. |
| [Settings assessment](protections.py) and [CI tests](test_step2.py) | Local review tools | Assess saved settings and exercise the proposal offline. |
| [Outgoing content checks](outgoing.md) | Trusted local caller | Check the proposed public text and every outgoing commit before publication. |

## What Claude would see

The discussion workflow reads the two immutable commits, their [Git trees](https://docs.github.com/en/rest/git/trees#get-a-tree) and regular text [blobs](https://docs.github.com/en/rest/git/blobs#get-a-blob). It rebuilds directory identities and checks each blob's length and object ID. It gives Claude every head file, including unchanged files, plus all base identities, old text for changes and deletions, modified hunks, and file operations. Additions and deletions refer to the full new or old file. Only the base instructions carry authority. The request, earlier answers and source appear as untrusted JSON. No PR checkout or candidate command is used for discussion.

The proposed limits are 60 changed files, 256 tree entries per revision, 400 KiB of distinct source bytes and a 512 KiB final prompt. Over-budget input, incomplete evidence, private filenames, detected credentials, invalid UTF-8, binary content, links, submodules and stale revisions stop review. Credential detection is a backstop. Review and scan the material before it becomes public.

The pinned [Claude Code Base Action](https://github.com/anthropics/claude-code-action/blob/b4703608000d30d6a111cd21abd87d051ab75da9/base-action/action.yml) accepts `prompt_file` and the subscription credential. The [action reader](https://github.com/anthropics/claude-code-action/blob/b4703608000d30d6a111cd21abd87d051ab75da9/base-action/src/run-claude-sdk.ts) passes the UTF-8 prompt to the [locked SDK](https://github.com/anthropics/claude-code-action/blob/b4703608000d30d6a111cd21abd87d051ab75da9/base-action/bun.lock). SDK 0.3.358 streams the request to the CLI. Only a short file path crosses the action input. The model must echo a fresh receipt at the very end of the evidence. A missing receipt, compaction or a failed session pauses the exchange. This checks for a missing tail. It cannot prove that the model reasoned about every line.

Claude receives no GitHub publishing credential. The draft disables [built-in tools, skills and MCP access](https://code.claude.com/docs/en/cli-reference) and validates plain JSON outside the model. Anthropic's [structured-output mode](https://code.claude.com/docs/en/agent-sdk/structured-outputs#recognize-the-structuredoutput-tool-call) would add a tool. The trusted validator rejects sessions reporting tools, servers, tool calls or denied requests. Only the position and reason leave that job. The protected environment must allow main only. Confirm the hosted runtime, subscription and real session metadata before activation. See the remaining [discussion history safeguards](claude-ledger.md).

## What the independent check would verify

A task cannot change the workflows, checks they invoke, shared instructions or listed Windows controls. Only trusted base scripts run the checks. The candidate supplies data and an exact copy of the base policy. A missing baseline, missing policy, unexpected file type or stale merge stops the job. [GitHub's PR merge reference](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#pull_request) provides the candidate.

The baseline requires `policy.py`, `task.json`, `test_gate.py` and `test_dispatch_policy.py` in both trees. The Windows job selects an existing x64 Python 3.14 from the [hosted tool cache](https://github.com/actions/runner-images/blob/main/images/windows/Windows2025-Readme.md#python). It fails if that interpreter or [Windows reserved-name handling](https://docs.python.org/3.14/library/os.path.html#os.path.isreserved) is missing. No installer runs.

The policy receives an isolated application directory with synthetic task ID and revision, an independent 48-digit hexadecimal call ID and nonce, a mode and a directory. A permit must return the nonce. A policy refusal must identify the call. Missing task files, absent application arguments, malformed context and unapproved tasks must return an error and block the request. Diagnostic reads and patches must allow `owned.txt` and refuse `other.txt`. Other cases cover unlisted commands, traversal, reserved names and forbidden edits. Commands and paths are JSON data. The probe never executes a requested tool.

**Proposed first line of the PR body** when an existing test or check changes, moves or disappears

> Checks changed — Cover a malformed request that previously reached the writer.

Hermes would write the explanation. A new test alone needs no notice. The comparison includes old paths, so moving a test outside its directory still counts. The check requires a reason on the first line and leaves its accuracy to review. The reason cannot authorize a protected edit. Register any new naming conventions in the trusted path rules before relying on them.

The final job requires exactly two [successful job results](https://docs.github.com/en/actions/reference/workflows-and-actions/contexts#needs-context). A fresh read of the PR must still match the request body, base, head and tested merge. A change requires a retest. Require `verify` from GitHub Actions app `15368` with strict updates in the separate branch ruleset. CodeQL stays a separate server requirement. The app ID alone cannot identify the workflow. Check the trusted workflow path, run and attempt before accepting a result.

## Local evidence

The workflow tests use Python, PyYAML and Node. They execute inline JavaScript, so use only a trusted copy. The assessment needs only standard Python. Run the tests from that copy with the reviewed dependencies already available.

```text
python -I -B test_step2.py
python -I -B test_maintenance.py
python -I -B test_discussion.py
python -I -B test_outgoing.py <trusted-scanner-executable>
python -I -B protections.py <saved-settings.json>
```

The [discussion tests](test_discussion.py) run [104 round assertions](test-rounds.cjs) plus [source and session cases](test-evidence.cjs) with fake GitHub services. The draft files themselves and a large unchanged file are checked as untrusted text. The tests include 49 refusal cases. The 12 CI tests and seven [outgoing tests](test_outgoing.py) are separate. An offline pass cannot establish hosted enforcement.

Separately, a reviewed copy of the proposed Windows policy passed all 38 synthetic cases in isolated Python 3.14.9. Repeat them on the exact candidate. This test covers the policy process only.

The assessment reads one or more redacted JSON snapshots with `repository`, `visibility`, `branches`, `rulesets`, `main_paths` and `prs`. The test's `settings()` function shows the field layout. Include the main file text in `main_codeowners`, each open request's current head checks in `checks` and separate ruleset details where available. Omitted [bypass lists](https://docs.github.com/en/rest/repos/rules#get-a-repository-ruleset) stay unknown. The expected review layer has no bypass. The update layer admits only the owner's user ID. Exit 1 means missing, mismatched or unreadable evidence. Exit 0 covers the supplied settings and check metadata only. It proves neither freshness nor enforcement. Keep snapshots and access records outside public repositories.

## Before activation

1. Establish an independently reviewed bootstrap and maintenance path with the owner. This ordinary task workflow cannot seed, replace or approve its own trusted base. A branch name or a PR explanation grants no maintenance authority. Require the machine account as PR author and the owner as sole reviewer and merger. Preserve the existing protections.
2. Establish the trusted harness instructions, owner file, Windows policy and reviewed checks together. Verify the actual hosted action run, linked app, CodeQL results, secret scanning and push protection. Require Gitleaks on every outgoing commit before publication. A missing scanner stops publication.
3. Prove the native Windows worker separately. The full dispatcher tests require the pinned Hermes runtime and Windows dependencies. Retest actual private reads, denial of unlisted commands, successful permitted edits, broken hooks and recovery through the installed dispatcher. A hosted policy result cannot close these gaps. Keep unattended work disabled.
4. Bootstrap Forever separately. Keep the common owner rule. The harness workflow refuses Forever. Before game changes can pass, establish approved checks for Lua 5.1 syntax, Luacheck, Busted, manifests and synthetic simulation as applicable. The final job must require all applicable results. An empty repository supplies no evidence.
5. In each repository separately, establish workflow-edit refusal and an approved, current harmless PR with passing checks. The owner must verify that the machine cannot merge it, main stays unchanged and the owner can merge. Record exact revisions and identities privately. A refusal caused by absent review or a failed check does not count.
