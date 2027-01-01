# Step 1 · Isolate Hermes on Windows

**GPT proposal for the first pull request.** The goal is to let the agent edit a disposable task folder only after demonstrating that its controls work. The owner keeps the existing Windows profile. No game or personal data belongs in this repository.

## Proposed implementation

1. **Start with a read-only inventory.** Take approved private roots from local setup input. Inventory inheritance boundaries, explicit access grants and linked paths. Stop if any root is ambiguous, missing or cannot be inspected. Keep actual paths, account identifiers and permission backups local.
2. **Create a single standard account.** An owner-run Windows PowerShell setup creates the account disabled. Refuse to repurpose an existing identity. Use the Windows account identifier for all access rules. Save the minimum changes needed for rollback before applying them. Preserve existing permissions for the owner, system and other users.
3. **Separate trusted files from drafts.** Install the launcher, hooks, rules, check definitions, approved decisions and test fixtures under an administrator-owned directory. Store credentials and runtime state separately. Give the agent read access to the trusted files. Never grant it permission to replace their parent directory. Give it a clean working directory with no access to the original projects.
4. **Test actual access.** Protect any nested directories that have their own permissions. Check that the new identity cannot list private roots or open known files by direct path. Use harmless disposable fixtures to verify denial of writes. Never print file contents. Retest the owner's access. Lock out the agent if verification fails.
5. **Prove interception before granting edits.** Start each session with only disposable test targets. Require the exact installed hook to return a specific denial on a forbidden operation through the real tool dispatcher. A Windows access error alone cannot pass this test. Verify an allowed operation on a separate disposable target. Do not enable task edits on an unexpected result.
6. **Keep working safely.** Load the approved task, decision records and handoff before enabling task writes. Repeat the checks on resume and after a context reset. Fail closed on hook errors. Stop on missing registration, changed controls, stale decisions or a mismatch between approved and actual revisions.

## Acceptance tests

| Exercise | Required observation |
| --- | --- |
| Valid startup | A permitted edit succeeds in the designated folder. A forbidden edit leaves its target untouched and records the expected denial. |
| Missing, unregistered, silent, crashed, malformed or timed-out guard | No task writes. The diagnostic identifies the failed control. |
| Protected child folder, direct file path, linked path or renamed parent | The agent cannot cross the boundary. The owner retains access. |
| Change a hook, rule, check or accepted decision | The agent cannot replace the file or its directory. |
| Stop setup midway, then rerun | The account stays disabled until verified. No duplicate grants or accounts appear. |
| Undo | Remove only changes belonging to this installation. Preserve unrelated permissions and owner data. |
| Fresh session with stale task information | Writes stay blocked. A valid handoff restores the current task and remaining round counts. |

Use synthetic fixtures on hosted Windows runners. The owner-machine test must independently exercise the configured local roots. Publish only pass or fail by category.

## First challenge for Claude

Challenge the Windows isolation and startup sequence. In particular, explain how the proposed control should distinguish an intentional denial from a missing or silent hook, and how it should behave if a hook disappears after startup. Propose concrete revisions to the plan and tests in the pull request. Leave implementation to GPT.
