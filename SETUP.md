# Windows isolation proof

This is a one-time access test for Step 1. It runs the actual Hermes dispatcher against an empty workspace. It never starts a model, enables an interactive work session, installs a service, or contacts GitHub as the worker.

## Prepare without administrator rights

Use 64-bit Windows PowerShell 5.1. Prepare.ps1 accepts Source, Uv and Destination. Supply a clean checkout of the pinned upstream Hermes revision, the path to the uv executable and a new private folder. Preparation exports only tracked upstream code, downloads a separate Python 3.14.9 runtime and installs the locked Windows dependencies from wheels with hash verification. The owner's Hermes profile stays separate.

Keep the kit outside Git. Its private local.json contains the game folder in game, owner folders in privateTrees and a list of paths to probe in targets. Include the owner profile, every private tree, game root, logs directory and representative files. Never upload that file, permission backups, runtime archives or test output containing paths.

Setup.ps1 defaults to Audit. Audit checks that Secondary Logon is available, inventories the configured paths and writes scope.txt beside local.json without changing accounts or permissions. Keep this file private. Prove refuses a different list. SelfTest checks arbitrary local groups, callback grants, disposable permission inheritance, reversal and process cleanup. Neither mode needs elevation. The kit also runs test_gate.py offline.

The private inventory inspects permissions without reading the files. It flags grants outside the owner, Administrators and SYSTEM. It also selects a representative of each distinct owner, group and access list per tree and object type. It skips local junctions whose targets are inventoried separately. An unexpected link or inaccessible entry stops setup. The proof checks a point in time. Recheck after changing the protected trees or group memberships.

## Live proof

Close the game. The owner runs Run-Setup.cmd as administrator from the prepared kit. Prove records a unique setup marker before creating one disabled local user named HermesWorker. Setup grants no administrator role. It denies network and remote desktop logon for that user. The probe returns its actual Windows group memberships over a local pipe and waits. Only the new user receives denial entries at game boundaries, matching private grants and conditional grants. Existing file contents and other users' grants are preserved.

The worker can read the installed controls and modify its scratch area. A random temporary password allows one local test process. The account has a short expiry and is disabled immediately after the process is started. A job object limits the lifetime of the probe and its children. The probe verifies its Windows identity, tests private paths without reading their contents and attempts to open trusted controls for modification without writing to them.

The hook must block a forbidden edit with a unique challenge. An operating system access error alone cannot pass the test. Only a matching single-use permit can create the disposable witness. The parent records success locally after rechecking the owner’s access and the disabled state. The account stays disabled pending the separate sign-in step.

## Recovery

Stop on any failure. Codes 21–23 indicate an invalid test request or identity, 24 an unexpected private access result, 25 a writable control and 26 a runtime or hook failure. The owner can run Setup.ps1 with mode Undo from an elevated Windows PowerShell session. This disables the recorded identity and removes its added file and folder access rules. It skips missing paths, checks for residual denials and reports any other differences from the recorded access lists without overwriting unrelated changes. The disabled account, logon restrictions, private records and install files are retained. Setup refuses to adopt another account or overwrite an existing installation.

This proof covers the configured paths and the dedicated writer. It does not grant access to ordinary Hermes tools or prove that other programs on the PC are isolated. Recheck the boundaries after a client update, permission change or runtime change.
