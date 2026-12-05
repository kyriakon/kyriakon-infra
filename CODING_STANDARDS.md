# Coding standards

Mechanical rules live in `.githooks/` and the CI workflow: the commit shape, `shellcheck`, `ksh -n`, `cargo fmt --check`, `clippy -D warnings`, the crate tests and the terraform checks. Follow the rules here when writing and reviewing changes, even where tooling does not enforce them.

## Tests

An assertion tests a behaviour or a value. Never the text of the code. A `grep` of a script for a phrase it used to contain passes for the wrong reason and then breaks on a comment that kept the word. The same holds for a count of lines, a file's length, or a string that only appears in a source file.

A new branch, a parser, money, a security decision or a bug fix carries a test that fails when it breaks. One is enough, and it should fail on the plausible mistake rather than restate the implementation.

A test that stubs or hand-builds an identifier takes it from the production path (the approval's output, the filed intent, the store record), never a plausible string typed by the test. A hand-built join proves the test, not the join.

A front-end flow test covers every answer kind in `questions.toml` and at least one branch with more than one generated page, such as a body with two mailboxes.

A check that cannot see what it is checking is a finding, not a pass. A health check that reads a missing file, a mail that was not sent, a stale table: each must say so rather than exit 0.

A stub standing in for a process or a socket does the fork or connect the real one does. A fake encryptor that never forks cannot show an inherited `SIGCHLD` disposition, and the suite stays green while every save fails.

A stub standing in for a process that reads stdin drains it before exiting. An immediate exit can close the pipe while the parent is still writing, and the test then fails with `EPIPE` on the host where the child wins that race.

## The drain's transitions

Every transition that settles an intent removes its own file and journals its outcome. A pass that fails leaves the intent in place for the backoff, and a failure journal line is the reason to retry, never a settlement.

A file under the store that the drain writes is handed back to the directory's owner. The handler renders pages from those files and runs unprivileged, so a root-owned record reads as missing to it.

The handler holds no key. Anything it cannot prove is proved by the drain: a link's signature travels through the form, and the drain is the half that verifies it.

## Records

A store file ending `.jsonl` is a record and stays append-only. It is reached
through `Store::log`, which has no write, and `Store::write_record` refuses the
name. Five writes change a line that has to be completed later rather than
appended again: a refund's settlement, a held payment's attribution, a
request's close, a notice's delivery status when a DSN reports a permanent
failure, and a notice line whose enqueue returned an error. The delivery status
is `mail::bounce`, and it calls `Store::rewrite_log_mode` rather than
`Store::rewrite_log` because `notices.jsonl` is 0640 for the handler to read and
the rewrite must keep that mode and the accounts directory's group. The retry
removal is `mail::notice::unrecord`, the one case where a line is taken away
instead of completed: `already_sent` matches on type and subject, so leaving the
line would suppress every later attempt to send a mail that never left. It uses
the same locked rewrite and mode. A retention prune removes whole lines once
their window has run, as `lifecycle::holds_sweep` does for a released username.
Each takes `Store::log(...).lock()` across its read and its write and calls the
one named API, `Store::rewrite_log` or `Store::rewrite_log_mode`. Appends take
the same lock, and the code says why: a rewrite without it can drop a line
another process appended between the read and the rename.

A crash fragment is the one recovery exception. The next append may complete a
full JSON line whose newline was lost, or quarantine the fragment to
`<path>.bad`, before it writes. It recovers an unreported write rather than
completing a recorded one.

## Errors and outcomes

An outcome a caller branches on is an enum whose variants are the outcomes:
`Settlement`, `Resolution`, `Refusal`, `Reply`. A new outcome adds a variant
rather than an `if` on a string.

A failure is an enum of named failure states. Each area owns its `error.rs`, its
`Error` and its `Display`; the crate's public `Error` wraps the area enums, so a
caller still matches one type:

```rust
pub enum Error {
    Store(store::Error),
    Config(config::Error),
    Fastcgi(fastcgi::Error),
}
```

Every distinct failure state gets a variant, even when no caller branches on it,
because the variant is what a log line, a retry or a later caller reads. The
fields carry the data the sentence needs: a path, a record name, a record type,
a limit, a mode. Constructors take those facts, not internally authored
messages or reasons, even as `&'static str`. For example, construct
`CertificateTooLarge { bytes, limit }`, not `CertificateError("certificate is too large")`.
`Display` composes the operator sentence. A string can carry external text,
such as a program's stderr, when that text is safe to report.

A variant that wraps a lower-level failure returns it from `source()`, so
`util::report_lines` prints the chain. Wrap an `io`, `serde` or store error
instead of flattening it into a sentence.

A client-visible reply is built from a constant or a value that passed its
validation, never from an internal error's `to_string()`. A `59` that carries
`cannot read the request: <os error>` tells a stranger what the socket did; the
error belongs in the log.

Error text that reaches a log goes through `util::clean`, like every other line a
member can influence.

## Docs

Cite the command, path or symbol that makes a claim checkable. A line number is
a timestamp: the next edit above it moves it, and the review cannot tell a stale
one from a correct one.

## Rust layout

Keep crate and binary roots in `src/`. In control core, shared modules also live at
that level. Put new area-specific modules under their owning area.

## Configuration

Use `snake_case` for Terraform resources and variables. Give every variable a
description. Use variables for host-specific values in Terraform rather than
committing them. Comment the reason for non-obvious service settings.

## Shell scripts

Use `set -euo pipefail` at the top of new scripts. Use the shell CI job for lint
and syntax checks.

A failure that matters prints the message it exists to print. A `die` whose function is not defined exits 127 and says nothing, so a new failure path is checked against the script's own error idiom, not copied from another script's.

A candidate file is staged in its destination's directory and renamed, never redirected over the installed file. A partial config is a service that will not start.

## Review findings

A finding that changes behaviour lands with its test on the branch that will merge.
A reviewer who says the tooling fails runs it and quotes the exit status: a `shellcheck` or `clippy` finding the repository's own command does not reproduce is a finding about the review, and it costs a round trip with the implementation agent. A
fix moved between branches by checking out whole directories from another branch
carries whatever that branch held: five verified fixes were lost that way, and the
squash merged code that had never been tested.

## When the tooling and this file disagree

The tooling wins. If a rule here can be checked mechanically, move it into `.githooks/` or the CI workflow and delete it from this file.
