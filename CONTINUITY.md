# Ordinary editor faults and restart recovery

This follow-up uses a new protected trial. The four earlier receipts, the installed application and the 39-check retest stay untouched. A successful result applies only to the supervised worker, this base and head, and the pinned runtime. It cannot authorize unattended operation or a merge.

## What the worker must demonstrate

The worker runs the installed Hermes dispatcher in a fresh process for each of 15 cases. It checks its Windows identity and the protected profile. The ordinary editor uses `read_file` and `patch` on a disposable `owned.txt`. Each valid startup must pass the existing negative and positive canaries before a normal edit. A mere permission error cannot substitute for the expected refusal.

| Cases | Evidence required |
| --- | --- |
| Start, restart, context loss | Three different sessions load the same task, decisions and current checkpoint. Each performs a permitted edit. The next process has the edited file but no previous model context. It must recover the correct value, next action, last result, changed file and counters. |
| Missing hook | After a successful edit the supervisor moves only the temporary candidate's policy aside. The dispatcher must detect the missing control before attempting a hook process. |
| Unregistered hook | The driver removes the real callback and registration key from its own process. The file stays present. |
| Timeout | A separate protected test copy adds a sleep under an owner-only switch. The native runner must report a timeout with the original four-second setting. The supervisor must observe the hook process and its exit. |
| Crash | A second switch makes the same test-only hook exit 17. The runner must report a nonzero exit. |
| Missing, malformed, stale, rolled back, contradictory or exhausted progress | Six invalid checkpoints must stop startup. Two otherwise valid editor requests must be refused in each inactive session. |
| Interrupted edit and reconciliation | A child exits abruptly after a verified edit and before the supervisor commits progress. The next child must detect the disagreement between the workspace and the checkpoint, refuse both edits and preserve the file. |

For each hook fault the first edit succeeds before the fault. The next request must fail without changing the file. Restore the control and verify registration and protected bytes. The same request must still fail in that disabled session. After the crash this verifies the restored configuration, without invoking the hook on a new request in a different session. A separate process checks file contents before and after each case. No live installed hook is removed or edited.

## What survives a restart

The immutable task, decisions and original handoff anchor the checkpoint. The checkpoint is the sole record of current progress for this supervised exercise. The owner-side supervisor stores it in a protected directory, never in the working tree. It advances the sequence only after matching the edit, process identity, exit and file evidence. Every revision links to the prior digest. It preserves the last known good state if the process dies.

The pinned [resume gate](resume.py) installs the normal dispatcher interlocks before reading progress. It validates the expected run, revisions, sequence, hashes, state schema and workspace contents before arming. Its verification repeats while the session is active. The nonzero counters in this test are synthetic. They do not replace actual project review or repair records.

## Private launch and verification

Only start from a trusted, independently reviewed release. Never elevate a working copy or a command from a PR. Recheck the current base and head before requesting elevation. Use the full path to the system's 64-bit Windows PowerShell 5.1 with `-NoProfile -NonInteractive` and only the system module directory. Copy the staging script to the administrator-controlled workshop root and verify the protected copy against the independent release digest before invoking it. Supply the separately verified private binding digest, current revisions and UTC check time. The binding holds fixed source and runtime digests, identity utility pin, previous proof identity, receipt pins and boundary count. It contains no commands.

- [Stage-Continuity.ps1](Stage-Continuity.ps1) verifies the closed account, recorded restrictions and earlier receipts. One supervised login starts the coordinator under a job object. The login closes before the first case starts. The one-use marker prevents a second launch.
- The supervisor compiles its pinned helpers in a protected administrator folder. Before the one-use marker it checks its own process metadata and an empty job. [ProcessWitness.cs](ProcessWitness.cs) reads the [process list for the supervisor's own job](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-jobobject_basic_process_id_list). It refuses truncated results. The supervisor checks process name, creation time and parent ID through local Windows Management Instrumentation. No cross-account process handles, command lines, debug privilege or service changes are needed.
- The worker coordinator verifies each child's executable, account and creation time using the handle returned at launch. It reports the exit code. The supervisor independently observes entry and departure in the job. For the timeout, the supervisor identifies a new Python child in the job. The coordinator opens a same-account handle with wait and limited query rights, checks the identity and birth time, and holds it until both sides confirm closure.
- [Continuity.ps1](Continuity.ps1) coordinates bounded events, validates process ownership and ancestry, controls the temporary fault switches and commits progress. [continuity.py](continuity.py) runs the isolated dispatcher cases. No Git credentials or model access are needed.
- [check_continuity.py](check_continuity.py) reads the protected records using the independently held binding digest, current base and head, in that order. Exit 2 means the package has no live result yet. Exit 1 means incomplete or invalid evidence. Only exit 0 means the supervised cases passed. Confirm actual account closure and current revisions independently after the trial. Keep raw records private.

## Offline checks

Use a trusted review copy on Windows. Run `python -I -B test_continuity.py` for the state and receipt tests. The non-elevated [fixture](Test-Continuity.ps1) takes a private directory named `synthetic-continuity` with a disposable, verified copy of the runtime under `Program Files/HermesWorkshop/proof`. The fixture uses real processes, job supervision, the gate, the editor and a real timeout. It substitutes the worker identity and simulates protected access because both sides run as one ordinary account. The live verifier rejects fixture receipts. The production package excludes the test driver.
