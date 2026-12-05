# kyriakon-infra

[Kyriakon.net](https://kyriakon.net/) offers private email and a place to publish for individuals, parishes and ministries. We are Orthodox Christians and run the service on OpenBSD. We host static websites, Gemini capsules and private Git repositories for `pass` password stores.

This repository contains every non-secret part of our infrastructure configuration. You can read the [threat model](docs/threat-model.md) to see what the service protects and where that protection ends.

For account options and pricing, see [Hosting and membership](https://kyriakon.net/hosting.html). For what we can disclose and what we will not build, see the [transparency statement](docs/transparency.md) and [refusals](docs/refusals.md).

## Stack

| Layer | Choice |
|---|---|
| Host | Hetzner Cloud, OpenBSD |
| Mail transport | OpenSMTPD, DKIM-signed by `filter-dkimsign` |
| Mail retrieval | Dovecot over IMAP, BSD auth against the system accounts |
| Mail storage | Maildir, encrypted at ingest by `kyriakon-encrypt` |
| Anti-spam | `spamd` greylisting, with an exemption table for mail that must pass |
| Static sites | OpenBSD `httpd` |
| Site upload | `sftp` in a chroot |
| Gemini | `gmid` |
| Git and `pass` hosting | `git-shell` |
| DNS | `nsd` as a hidden primary, Hurricane Electric as secondary |
| TLS | `acme-client`, with `relayd` terminating 443 |
| Firewall | `pf` |
| Provisioning | Terraform (`hcloud`) and the `hcloud` CLI for throwaways |
| Control plane | `control`, Rust FastCGI responders for the form and for member sites, a root-side drain and the operator console |

## Layout

```
terraform/            hcloud provider, the live root and the restore template recipe
openbsd/              every config the box runs, plus the restore template's files
scripts/              deploys, the drain's scripts, certificates, backups, checks
control/              the control plane: handler, drain, store, ledger, pages, console
kyriakon-encrypt/     the CLI the save path runs to encrypt each message
dovecot-plugin/       the Dovecot storage hook that hands mail to kyriakon-encrypt
docs/                 threat model, terms, privacy, runbook; planning under docs/planning/
CONTEXT.md            the words this project uses, and what they mean here
```

## Checking a change

```sh
# Both crates, because there is no workspace root.
cargo fmt --manifest-path control/Cargo.toml --check
cargo test --manifest-path control/Cargo.toml
cargo clippy --manifest-path control/Cargo.toml --all-targets -- -D warnings

cargo fmt --manifest-path kyriakon-encrypt/Cargo.toml --check
cargo test --manifest-path kyriakon-encrypt/Cargo.toml
cargo clippy --manifest-path kyriakon-encrypt/Cargo.toml --all-targets -- -D warnings

# The lock file is committed, so init reads no state.
terraform -chdir=terraform init -backend=false -input=false
terraform -chdir=terraform fmt -check -recursive
terraform -chdir=terraform validate

ksh scripts/self-test-all.sh          # every script's --self-test, one line each
shellcheck scripts/*.sh .githooks/commit-msg .githooks/pre-commit .githooks/pre-push
```

CI runs these checks on every pull request. `scripts/check-hygiene.sh` runs on the box and reports its live state: permissions, the installed scripts against the checkout, the store's ownership, the greylist pair, and the address alerts go to.

## Deploying

`docs/runbook.md` has the order. The deploys are `deploy-control.sh`, then `deploy-mail.sh`, then `deploy-relayd.sh`, all run by a human as root. A subset of changes is propose-only: `pf.conf` and `sshd_config` edits, and `terraform apply` or `destroy`, are drafted as a PR diff and run by hand.

## For agents

`AGENTS.md` has the orientation, the build and test commands, the code style and the never list. `CODING_STANDARDS.md` is what a reviewer enforces beyond the tooling. The repository's hooks in `.githooks/` check the commit shape, `shellcheck` and `ksh -n` on staged scripts, and refuse a push from a branch that is behind `main`.
