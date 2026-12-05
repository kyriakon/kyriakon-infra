# Confined member file writes on OpenBSD

Research for [Research confined member file writes on OpenBSD](https://github.com/kyriakon/kyriakon-infra/issues/1231), 2026-12-05. Source review, not an implementation or OpenBSD VM result.

## Existing boundaries

The [handler sandbox](../../../control/crates/handler/src/sandbox.rs) deliberately cannot access /home; the [static sandbox](../../../control/crates/static/src/sandbox.rs) is read-only. The [static resolver](../../../control/crates/static/src/resolve.rs) walks components with openat and O_NOFOLLOW; issue [815](https://github.com/kyriakon/kyriakon-infra/issues/815) explains why. Do not expand either to write arbitrary member trees.

[Session code](../../../control/crates/core/src/account/session.rs) and [authcheck](../../../scripts/kyriakon-authcheck.sh) distinguish handler-written sessions from root-owned login proofs (account and expiry); the drain verifies proof independently. [doas.conf.control](../../../openbsd/etc/doas.conf.control) permits one fixed auth checker. A compromised handler cannot mint proofs, but can misuse proofs of sessions it possesses; do not claim this prevents all compromised-handler writes. MCP grants need equivalent independently verifiable binding to account/site, scopes, expiry and revocation; a handler-supplied username/scope alone is insufficient.

[Provisioning](../../../scripts/provision-member.sh) creates root-owned chroot boundary and member-owned publication directories; [group web](../../../scripts/provision-group-web.sh) maps domain to site account. [lapse](../../../scripts/lapse-user.sh) removes upload rights through login class/group; it does not automatically govern a new helper. [quota](../../../scripts/quota-apply.sh) enforces user quotas on /home. Verify keyless accounts and own-domain site-owner changes: do not infer publishing eligibility from a hostname, upload key, or mere UID.

## Options

1. Give handler write permissions to every tree: reject. One remote compromise spans members, quotas may be charged to wrong UID, and private data boundary expands.
2. Run writes in root drain: reject as ordinary editor path. Large untrusted content and path handling should not run as root; cron latency and spool duplicate storage are unnecessary. Keep lifecycle and provisioning in drain.
3. Local SSH/SFTP impersonation: reject for now. A shared service key creates another broadly privileged credential, extra protocol/connection overhead and scope/lifecycle checks still needed. Never reuse member credentials.
4. Dedicated root Unix-socket broker spawning a per-member worker: viable if load proves demand, but additional long-lived privileged listener, framing and process management. Unix peer credentials authenticate service UID, not end member ([getpeereid](https://man.openbsd.org/getpeereid.3)).
5. Fixed on-demand executable invoked by doas, then irrevocably confined to member: preferred, subject to VM spike and review. No persistent root listener, no shell or arbitrary command, no general doas as member rule. [doas.conf(5)](https://man.openbsd.org/doas.conf) supports an exact executable and args with zero arguments; this is command confinement, not end-member authorization.

## Proposed process boundary

- Public browser/MCP handler receives, authenticates, limits body, enforces exact Origin/CSRF for browser writes; OAuth access tokens must be audience-bound and scoped. Untrusted member JS never shares the authenticated origin. Cookies alone are insufficient against sibling-origin requests.
- A root-owned helper executable accepts a small fixed/bounded authorization envelope via stdin, no caller-supplied host paths/commands/environment or credentials on argv. Check trusted root-owned authorization record, revocation, expiry, operation scope, account state and canonical site-owner mapping; reject system UIDs, deleted/reassigned accounts and ambiguous group ownership. Bind proof/grant to stable account identity/site generation, not a reused username alone. Existing browser proof is an input to this design, not a complete new authorization mechanism.
- Resolve trusted root-owned chroot boundary before dropping privileges; no user-controlled content parsing, directory traversal, renderer, decompression, or file writes as root. Close inherited descriptors except bounded I/O and any explicitly reviewed guard, chroot then chdir to root, set supplementary groups to minimal allowlist, set all real/effective/saved GIDs and UIDs to member, verify identities and fail closed. [chroot(2)](https://man.openbsd.org/chroot.2) warns about outside directory descriptors; [setgroups(2)](https://man.openbsd.org/setgroups.2), [setresuid(2)](https://man.openbsd.org/setresuid.2). No ability to recover root. Avoid privileged parsing beyond a small authorization header.
- Lock unveil to permitted directories, then pledge only tested promises for operation, likely stdio/rpath/wpath/cpath (fattr or flock only if justified). No exec, inet, proc, id, chown or device creation after drop. [unveil(2)](https://man.openbsd.org/unveil.2), [pledge(2)](https://man.openbsd.org/pledge.2). Unveil remembers directories by identity; replacing roots must be considered. Worker reads only publishing/draft paths, never Maildir/repos/keys or other tenants.
- Process one bounded operation and exit. Use separate read/preview path or same confined worker with read-only promises. Bound child concurrency, bytes, path depth, file count and duration; stream uploads only after dropping privileges. No root-owned unbounded spool or secrets in logs. Monitor aggregate errors.

## Filesystem contract inputs

Keep private drafts under the individual SFTP chroot but outside public www/gemini roots, member-owned mode 0700, if layout decision agrees. Never allow fallback, preview, export or public cache to leak draft bytes; member may intentionally move their own draft into public tree. Keep configuration outside served roots; only selected nonsecret presentation fields enter renderer.

Walk one component at a time with openat, O_DIRECTORY and O_NOFOLLOW for parents; refuse traversal, dot paths (except deliberate internal staging), symlinks, nonregular files and unexpected hard links. O_NOFOLLOW only covers final component of each call ([open(2)](https://man.openbsd.org/open.2)). Never truncate an existing inode. Exclusive temporary file, member-owned, same filesystem, write bounded content, fsync, renameat relative to directory descriptors, sync directory where supported; handle ENOSPC/EDQUOT and cleanup. [renameat(2)](https://man.openbsd.org/OpenBSD-7.9/rename.2) provides a single-name replacement, not a multi-file transaction or conditional compare-and-swap. [quota(1)](https://man.openbsd.org/quota.1) documents FFS quota configuration; verify actual quota charging in VM, including temporary bytes and inodes.

Direct SFTP can ignore application locks and modify paths/contents concurrently. Content fingerprints detect stale edits but check-then-rename is not a strict CAS against SFTP. Do not promise atomic whole-site publish until draft ticket resolves this. Chroot and UID confinement must hold even when a directory is renamed during traversal. Review private-to-public hard links and renamed parent directories; never rely only on textual path checks.

Lifecycle: recheck root-owned state and grant on every operation; refuse lapsed/suspended/deleted, permit closing according to current contract. Coordinate operation admission and lifecycle/owner changes through a root-owned guard (design open): bounded in-flight operation policy, revocation and delete/reuse race; do not hold global drain lock during arbitrary uploads. SSH sessions already open have separate revocation semantics; do not claim immediate termination by removing group membership. Quota and authentication are separate controls.

## Required isolated OpenBSD spike before implementation approval

- Confirm exact installed release, doas no-argument rule, fail-closed identity/proof/grant checks, root-owned boundary, chroot/cwd/descriptors and permanent UID/GID drop; verify pledge/unveil denial after drop. No live config changes.
- Two throwaway members and an own-domain fixture: verify no cross-tenant or system files, Maildir/repos/keys, draft exposure, host mapping spoofing, stale/revoked scopes, suspended/lapsed writes, owner transfer and UID reuse. Test malformed paths, links, directory replacement, nonregular files and inherited descriptors.
- Confirm ownership and quota charging including draft/temporary files; quota exhaustion leaves old public file intact. Concurrent SFTP and portal saves, rename/delete, cancellation, crash and timeout; document guarantees rather than invent CAS.
- Test request bounds, concurrency, memory and latency; reject any root processing of arbitrary page/image bodies. No member-controlled execution; audit helper and exact doas policy. Only then decide whether a socket broker is warranted.

## Resolution

Prefer fixed, on-demand privileged authorization followed by a single confined member-UID worker. Keep the handler and responder boundaries, require independent authorization and lifecycle verification. Design is viable at documented syscall level; runtime behavior, exact privilege-transition order, synchronization and API schema still require isolated OpenBSD evidence. A dedicated spike decision should block approval of the concrete write contract, not be mistaken for implementation. No tests or deploys performed in this research.
