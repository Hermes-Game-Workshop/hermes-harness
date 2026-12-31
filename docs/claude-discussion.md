# Claude in pull request discussions

## Plan

A fixed workflow on main handles a new proposal from the workshop machine account. It reads an open pull request in this repository, checks the author's numeric identity and validates the base and head revisions. It ignores forks, edits, unknown senders, stale proposals and repeat deliveries.

The proposal starts with `Hermes discussion plan 1 HEAD` or `Hermes discussion code 1 HEAD`. Replace HEAD with the full current commit ID. A second line explains the proposal, evidence or changes since the last response. Hermes sends this as an ordinary comment without the owner carrying messages.

Use at most three exchanges per phase. Each later request must follow the previous response. Ask the owner about unresolved differences after the third exchange. Keep the separate two-attempt repair limit in the harness.

Use the Claude Code GitHub Action pinned to a full commit. Keep the Claude subscription token in a GitHub environment restricted to main. Only the read-only analysis job receives it. Give Claude public proposal text and the corresponding diff. Never run candidate code or expose editing tools. A separate job posts validated feedback on the same revision. Neither AI approves or merges.

## Acceptance

- A valid machine proposal receives one labelled Claude response on the correct revision.
- No secret is needed for the offline tests. A missing credential stops analysis clearly.
- A fork, stale revision, unknown sender, duplicate, out-of-order request or fourth round cannot spend the subscription.
- An outdated or malformed response cannot be posted as current advice.
- The owner alone publishes changes to the workflow through the maintenance branch and decides whether to merge.
