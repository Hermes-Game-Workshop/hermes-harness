# Before publication

This proposal checks public content without fetching or publishing. It needs a trusted, complete, local bare mirror, an approved task record and a proposed change. An owner-controlled caller must authenticate the record, bind the mirror to the repository and select the intended destination. Keep that caller, the approval, all local paths and the list of private terms outside Git.

[The content checker](outgoing.py) accepts the mirror path, approved task and proposal in `inspect`. The trusted caller supplies absolute paths for Git and the Windows Gitleaks 8.30.1 executable as `git_exe` and `scanner`, plus a nonempty `denied_terms` list. The executable digest must match the reviewed build. Keep both tools outside any candidate checkout. A mismatch, timeout, unreadable input, scanner failure or finding stops the check.

The task must specify the approved repository, starting commit, task branch and exact public file paths. The proposal must match and supply its head commit, title and body. Each outgoing commit, changed path and new blob is scanned, including content removed later. Run the same text scan over every outgoing message. Recheck after every change. The owner decides whether the material fits the approved topics and redistribution rights. A clean result grants no authority to publish.

The [synthetic tests](test_outgoing.py) take the trusted scanner executable as their only argument. They cover intermediate history, scope, private content, scanner identity and the difference between a scanner finding and the additional credential-pattern check. Use only a trusted review copy. No test creates a commit or contacts GitHub.
