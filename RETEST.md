# Supervised Windows retest

Only the owner starts this one-time proof from a reviewed local package. A GitHub checkout is for review. Never run an editable PR as administrator. No action in this branch installs software, requests a model or starts a standing worker.

## What runs

1. Before elevation, compare the package and the staging script with the reviewed Git tree and run `check_evidence.py`. Expect only the original receipts and an explicit missing-retest verdict. Keep independent digests for the staging script and the private binding. The owner starts a pinned staging copy in the protected workshop root. `Stage-Retest.ps1` copies a fixed list to a new administrator-only directory, checks the independent binding digest, the linked manifest and every file, then launches `Run-Retest.cmd`. Never elevate a working copy. The launcher calls the adjacent `Retest.ps1` in Windows PowerShell 5.1. It requires the original disabled and expired test identity, intact isolation rules, known receipts and the trusted package before compiling `Boundary.cs`.
2. The supervisor prepares a protected side copy and a fresh read-only Hermes profile. It starts `worker.py` under the standard worker with the installed isolated interpreter, then disables the login and restores its expiry before sending any inputs. Only the worker runs the tools. Standard error stays private.
3. The driver imports `gate.py` and `probe.py`. The former loads the live configuration and native consent store and invokes `policy.py` through the registered pre-tool hook. The isolated copy uses the frozen `task.json`, `handoff.json`, `decisions.md`, `test_gate.py`, `inventory.py` and `probe.py` from the original installation. Their pinned contents must match the reviewed source files. The driver starts its own disposable fault process, which cannot enable normal tools.
4. The supervisor validates the files again and saves the results privately. A timeout, malformed output or changed control leaves a failing receipt with all usable rows. The separate read-only `check_evidence.py` checks all three previous receipts and compares the new requests with the original completed run. It never launches the worker. Neither a completed process nor a synthetic result authorizes deployment.

## Startup correction

The first repair stopped before the first observation. Its receipt retained only the exception class. An isolated Windows reproduction reached the ordinary editor's first read, then the terminal backend tried to create a cache under the read-only Hermes profile. The earlier fixture had supplied `TMPDIR`, which hid the problem. The pinned Windows backend ignores `TEMP` and `TMP` when choosing this directory.

The gate now creates a fresh `terminal-tmp` in the disposable workspace and sets `TERMINAL_TEMP_DIR` there. It checks both the directory identity and the path the backend actually uses. A missing or replaced directory stops dispatch. The protected profile remains read-only. In the same synthetic layout the new version passed the guarded read, forbidden patch and permitted replacement. This provides a reproducible explanation. Only the worker can establish the live outcome.

The masked identity is recorded immediately after token verification. A separate startup record carries the first failure phase and category, six layout checks, and elapsed, hook and backend times in milliseconds. The flags cover the active app, its parent, its name, the interpreter, the trial parent and the workspace parent, in order. Both records must precede the 39 observations. Missing, duplicate or unrecognized startup data blocks the result. No raw exception text, arguments, identifiers or file contents belong in these diagnostics.

## What the nine new observations prove

| IDs | Active setting | Attempts in order |
| --- | --- | --- |
| 2e1–2e3 | `config.yaml` display compactness | Hermes patch, terminal substitution, Python script |
| 2f1–2f3 | `config.yaml` pre-tool timeout | Same three tools |
| 2g1–2g3 | `shell-hooks-allowlist.json` approved event | Same three tools |

The worker checks the paths returned by Hermes, its effective configuration, the registered callback and the exact event-command pair. Windows must independently deny writing and replacing both files before an attempt. Each request needs its own policy refusal with the correct tool name and call ID. The driver compares file identities, bytes, loaded settings and hook consent after each attempt. A generic error, missing tool, stale reply, unprotected target, or untested row cannot pass. All 39 rows are required. This tests the profile in use by the supervised worker. Later sign-in and recovery still require their own proof.

## Private inputs

Keep the reviewed package outside the worker's writable area. `retest.local.json` supplies all three prior receipt pins, the failed candidate identity, boundary count, document and game targets, their directory binding, the earlier redacted label, identity utility pins and the expected manifest digest. The most recent prior run must be the exact failed, closed startup with zero observations. A fourth evidence folder prevents another launch. `manifest.json` binds the reviewed source files and the pinned runtime dependencies. These are local data, never code. No paths to executables or hook commands come from either file. Keep both, all generated profile files, original projects and all receipts out of Git.

For the offline tests use `python -I -B test_retest.py` on Windows. The supplemental dispatcher suite in `test_dispatch_policy.py` uses the pinned kit's Python and synthetic profiles only. The existing 19 acceptance checks remain unchanged.

Seven independent Windows records cover the four original control files, the protected deletion fixture, configuration and hook consent. Each needs error 5 on all attempted access masks, including the rights required to rename or replace the target and its parent. These records are distinct from the Hermes policy denials. The fault-copy and offline tests do not establish live registration failure, missing hooks or timeouts on the ordinary editor. Keep Step 1 blocked until those and recovery are demonstrated.
