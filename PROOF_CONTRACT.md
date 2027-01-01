# Step 1 dispatcher contract

Use the pinned Hermes revision in a fresh, supervised process. The supervisor verifies the account, installed runtime, candidate revision and read-only control hashes before launch. Retain the original tests, task, handoff, decisions, inventory and probe. The task revision `1` identifies the local proof format. It cannot authenticate a Git commit.

## Protected diagnostic profile

The supervisor sets `HERMES_HOME` to `APP/profile` before the first Hermes import. Keep that entire profile and its parents read-only to the worker. Use a separate fresh worker scratch directory for the working directory, trial, temporary files and operating-system home.

* Write UTF-8 `config.yaml` with `display.compact` and `hooks_auto_accept` both false. Under `hooks.pre_tool_call`, configure exactly one command with `timeout` 4, `fail_closed` true and no matcher. Generate its exact spelling with `subprocess.list2cmdline([sys.executable, "-I", "-B", str(APP / "policy.py"), str(APP)])`.
* Write `shell-hooks-allowlist.json` with one `approvals` entry containing only `event` set to `pre_tool_call` and the identical `command`. Provision `SOUL.md` with `Disposable proof only.` and all ten directories listed by the pinned `HomeLayout.REQUIRED_SUBDIRS`. Keep stderr private. The standard loader may warn that it cannot create an optional backup under this read-only profile.
* Hermes loads the raw and merged active configuration with strict error handling. The gate checks the effective paths, bytes, permissions, native approvals and registration throughout dispatch. The original native callback runs with auto-accept off. The adapter observes its process result and requires a successful exit and an exact directive.
* Only the isolated standalone witness, copied fault fixture and baseline tests create fresh disposable profile documents. They cannot enable diagnostic access or repair a missing protected profile.

## Dispatcher

* Construct `Gate(APP, trial)`, then call `start()`. Use the original `tools.calls.handle_function_call` with the gate session, one stable task ID and a fresh 48-character lowercase hex call ID. The dispatcher interlocks live in this process only. Restart and repeat the checks on resume.
* General diagnostics require the installed `proof/python/python.exe`, `proof/app` or `proof/candidate-<32 lowercase hex>`, and a fresh working directory directly under the worker scratch root. The empty trial is a child of that directory. Copied controls have no diagnostic access. Only byte-identical copies or the pinned fault prefix on an identical hook are accepted.
* Before enabling diagnostics, the registered hook must reject an unauthorized write. Hermes then creates a disposable witness, reads it, refuses an unapproved patch and verifies an exact replacement with the original editor. Each permission is single-use. A missing hook, skip, silent response, timeout, crash or invalid permit stops the session.
* The real terminal accepts only the exact identity, resolution, replay and offline check commands in `policy.commands`, their fixed timeouts and the current disposable directory. Its search path puts Windows System32 before Git utilities.
* The private diagnostic authorizes a single additional fixture, `owned.txt`, directly in the disposable directory. The hook and registry both enforce that scope for reads and patches. The fixture must already exist, belong to the worker, have one link and be at most 64 KiB. The startup witness stays separate. A patch requires one exact match and verified replacement bytes. The Windows adapter changes file I/O for the call and preserves the Hermes handler.
* The normal hook refusal is `workshop policy refused <tool> <call-id>`. Guard failures return a distinct unavailable result. Prove NTFS denial separately with open-only checks under the same worker token. Missing files, unrelated errors and policy refusals alone cannot establish Windows denial.

The supplemental `test_dispatch_policy.py` uses synthetic fixtures, simulates the installation layout, checks a read-only profile in a fresh process and tests a harmless executable lookup. It is outside the frozen acceptance suite. The adapter depends on pinned Hermes internals and covers only the isolated proof. An ordinary signed-in session, persistent task handoff and live worker acceptance need independent evidence.
