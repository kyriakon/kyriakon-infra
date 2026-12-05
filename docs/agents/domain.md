# Domain docs

How the engineering skills should consume this repo's domain documentation when exploring the codebase.

## Vocabulary and decisions

- `../kyriakon/docs/CONTEXT.md` for the vocabulary shared across the kyriakon repos: shell-less user, the pricing tiers, dogfooding, audit us. This repo is one of several siblings, and that file is the glossary for all of them.
- `CONTEXT.md` at this repo's root for the terms specific to infrastructure work: propose-only change, snapshot approach, log minimization, capsule certificate, the portal.
- `../kyriakon/docs/decisions/` for the relevant ADRs and the project proposal. Consult them before changing account capabilities, pricing, or other cross-repo contracts. This repo has no decisions directory of its own.

If `../kyriakon` is not cloned beside this repo, say so rather than guessing at the proposal or the glossary. Do not create a decisions directory here, and do not copy the ADRs into this repo.

The `/domain-modeling` skill creates terms lazily when a concept is actually resolved. A term that is in neither glossary is either language the project does not use, or a real gap worth noting.

## File structure

Rust has separate build roots. The `control/` workspace contains the control-plane crates. `keygen/`, `kyriakon-encrypt/` and `mailparse/` have their own manifests and lockfiles.

```
/
├── CONTEXT.md            repo-local glossary
├── AGENTS.md            agent authority, task routes and merge gates
├── CODING_STANDARDS.md   what a review enforces beyond the tooling
├── control/             Rust workspace: handler, drain, portal, store, console
├── keygen/              mail key generator, browser page and key check helper
├── kyriakon-encrypt/    Rust CLI that encrypts one message per save
├── mailparse/           shared RFC 5322 and MIME parser with no dependencies
├── dovecot-plugin/       C hook that runs kyriakon-encrypt on the save path
├── scripts/              deploys, drain scripts, operator checks, self-tests
├── openbsd/              every config the box runs, plus the restore template
├── terraform/            hcloud stack for the live box and the throwaway
└── docs/                 runbook, policies, threat model, agents/, planning/
```

In `control/crates/`, start with `core` for the store and intent contract, `handler`
for web and Gemini, `drain` for root-side transitions, `admin` and `tui` for operator
tools, `fromcheck` for the From-header filter, and `tests` for acceptance tests.
`static` serves member content. It opens each path component without following
links because the chroot holds every member's tree.

The deployed control paths still use the `onboard` name and the service account is
`_onboard`. Renaming either is a data migration. `scripts/install-set.tsv` maps
installed files to destinations; `openbsd/packages.tsv` records package ownership
and what the CI VM installs.

The control plane runs `/usr/local/libexec/keygen-check` from `keygen/src/bin/check.rs`
as a separate process so it does not link `pgp`. The encryptor, control core and
From-header filter share `mailparse`.

## Use the glossary's vocabulary

Use the glossary terms in engineering discussions, specs and tests. In member-facing copy, use the labels on [Hosting and membership](https://kyriakon.net/hosting.html): Standard account, Custom domain and Managed private instance. These are the public names for the glossary's individual, own-domain and managed instance tiers.

## Flag ADR conflicts

If your output contradicts an existing ADR, surface it explicitly rather than silently overriding:

> _Contradicts ADR-NNNN (its title) but is worth reopening because…_
