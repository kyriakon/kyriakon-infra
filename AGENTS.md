# AGENTS.md

This is the OpenBSD infrastructure repo for kyriakon.net. Edit this guide only at the operator's request.

## Authority

- Live deploys and live `terraform apply` or `terraform destroy` are operator-only. Do not copy configuration to the live host. A Terraform plan is allowed.
- Firewall (`pf.conf`) and SSH (`sshd_config`) changes are proposal-only. Put the proposed diff and manual apply steps in the PR for the operator. Do not apply them yourself.
- Keep private keys, credentials, and real user data out of the checkout, including ignored files. Use fake values in examples. Never grant a standard account an interactive shell.

## Before changing anything

- Work on the requested task. Open the Ready queue only when asked to pick work, and ask before creating an issue. Read a ticket's `Spec:` link before implementing it. Use the [issue workflow](docs/agents/issue-tracker.md) for GitHub operations and the [triage labels](docs/agents/triage-labels.md) for triage.
- For account capabilities, pricing, or other cross-repo contracts, read the sibling glossary and relevant ADRs via the [domain guide](docs/agents/domain.md). If the sibling is missing, say what you cannot verify. Do not edit its ADRs as part of unrelated work.
- For code changes and reviews, read [the coding standards](CODING_STANDARDS.md). Use the [domain guide](docs/agents/domain.md#file-structure) to locate code and the [planning index](docs/planning/README.md) for local specs and research.

## Verification

- Run focused checks for the changed behavior. Use [the CI workflow](.github/workflows/checks.yml) for the build, lint and dependency commands. Use the [runbook](docs/runbook.md) for operator procedures, OpenBSD VM checks and fuzzing. macOS and Linux checks do not establish OpenBSD-specific behavior.
- Rust has separate build roots. Run Cargo from the relevant root or pass `--manifest-path`. Control integration tests need the workspace binaries and the separate `keygen-check` helper. Follow the `control` CI job for the build and test environment. Use the [drain test area map](control/crates/tests/tests/README.md) for a focused check.

## Pull requests

- Set up [the repository hooks](.githooks) with `git config core.hooksPath .githooks`. Use scoped conventional commits. Never force-push `main` or rewrite shared history without explicit operator approval.
- When asked to merge, verify that the reviewed head is still current, all required checks have succeeded on that head, and any explicit merge gate, such as a release rehearsal, has passed. Squash only through `ksh scripts/merge-pr.sh <pr>` under the [merge policy](docs/agents/issue-tracker.md#merging). Green CI does not replace an explicit gate.
