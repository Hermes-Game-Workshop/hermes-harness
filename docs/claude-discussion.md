# Claude in pull request discussions

## Plan

A fixed workflow on main handles a new proposal from the workshop machine account. It reads an open pull request in this repository, checks the author's numeric identity and validates the base and head revisions. It ignores forks, edits, unknown senders, stale proposals and repeat deliveries.

The proposal starts with `Hermes discussion plan 1 HEAD` or `Hermes discussion code 1 HEAD`. Replace HEAD with the full current commit ID. A second line explains the proposal, evidence or changes since the last response. Hermes sends this as an ordinary comment without the owner carrying messages.

Use at most three plan rounds and five code rounds. Code requires a plan answer marked agree or minor. Do not return to planning after code begins. GPT records minor differences and the chosen approach in the thread. Pause unresolved serious disputes for the owner. Keep the two-attempt limit for failed checks separate.

Both participants follow one AGENTS.md of fewer than 150 lines. The only line in CLAUDE.md is `@AGENTS.md`. Trusted instructions come from main. A pull request cannot replace the instructions for its own discussion.

Each attempt has one workflow comment with the request ID, phase, round, base, head, run ID and state. A failed or incomplete call pauses the round. A waiting record may be recovered only after the identical workflow run has ended. The harness saves outstanding work, including retry timing and repair count. Once access is available, Hermes sends a fresh authenticated proposal for the paused round. The previous answer is never inferred. A completed exchange cannot be retried.

If main moves, refresh the task branch against the new base, rerun the affected checks, invalidate older test evidence and submit a fresh proposal with the new head. Keep the same task and counts. A stale answer never authorises the next operation. This workflow handles the Claude exchange. Hermes schedules resumptions and enforces the separate repair budget.

Use the Claude Code GitHub Action pinned to a full commit. Keep the Claude subscription token in a GitHub environment restricted to main. Only the read-only analysis job receives it. Give Claude public proposal text and the corresponding diff. Never run candidate code or expose editing tools. A separate job posts validated feedback on the same revision. Neither AI approves or merges.

## Acceptance

- A valid machine proposal receives one labelled Claude response on the correct revision.
- No secret is needed for the offline tests. A missing credential stops analysis clearly.
- A fork, stale revision, unknown sender, duplicate, out-of-order request, fourth plan round or sixth code round cannot spend the subscription.
- A paused round is resumable without consuming a new discussion round. A finished round is never replayed.
- An outdated or malformed response cannot be posted as current advice.
- The owner alone publishes changes to the workflow through the maintenance branch and decides whether to merge.
