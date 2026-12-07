# Managed publishing: research synthesis and implementation gates

Research for [Verify confined publishing helper in an isolated OpenBSD VM](https://github.com/kyriakon/kyriakon-infra/issues/1243). This is a proposed architecture and acceptance checklist, not deployment approval. Detailed evidence, negative findings and pinned VM runs: [confined publishing VM](confined-publishing-vm.md). Preserve the existing lifecycle contract, independent hosting, shell-less accounts, pass.git and read-only static responder. New first-party code and security-sensitive fixtures in Rust; no new C or Perl outside the already required Dovecot plugin area. Historical probes are evidence only.

## Candidate boundaries

- Existing account drain remains lifecycle authority; root-owned account and site generation records bind browser proof, scoped PAT or authenticated SSH principal to the exact site. No OAuth, ambient username/hostname trust, or member-defined commands/hooks.
- A small Rust publication coordinator is a leading candidate (on-demand or supervised local service); make daemon choice explicit. Separate bounded authorization/admission and activation from untrusted Git, content and rendering workers. No public coordinator listener or root content parsing.
- Confine workers to exact site chroot, permanent member identity/minimal groups, closed descriptors, locked unveil and operation-specific pledge. Use native Git with protected configuration and an operator-only proc-receive adapter; prove the adapter's authority cannot be invoked outside an admitted transaction.
- Managed SFTP only edits private drafts, with cooperative session leases. Publish seals a stable snapshot under exclusive draft lease, checks expected base, commits ordinary files, and activates a protected immutable generation. Independent hosting retains direct SFTP.
- Durable reservation before worker launch; bounded resource admission and trusted completion witness. Uncertain crashes fail closed. Accepted publication pointer is the reader authority; Git success only after activation, refuse advertisement on unresolved mismatch. Retired generations are reconstructible source caches, subject to reader leases and quota. Keep accepted-event metadata apart from cache.
## Evidence versus remaining acceptance

| Boundary | Evidence in isolated VM | Required integrated acceptance |
| --- | --- | --- |
| Identity and paths | Permanent drop, chroot, locked unveil/pledge, denied traversal/link/device/exec/network; separate tenant sentinels | Real account/site mapping incl. custom domain and group owner transfer, UID reuse, protected root validation and no mail/key/repo leakage; hostile trees and descriptors |
| Authorization | Rust PAT checks incl. expiry, revocation, generations and malformed grant files | Real browser proof/Origin/CSRF, MCP grant store, SSH principal, concurrent revocation, no confused deputy or client-supplied authority |
| Managed SFTP | Actual OpenSSH session lease, sealed two-file snapshot | All writers participate; multiple sessions, conflict detection, bounded session lifetime and complete tree validation |
| Git | Native receipt, limits, data-only export, proc-receive ack and retries | Protected refs/config, first push, hostile pack/import, actual SSH transaction, no hook bypass, real process-tree supervision, no false success |
| Publication and recovery | Protected pointer, exact old/new reads, injected SIGKILL and split ref/pointer, durable reservations | Integrated Rust-only transaction, power-loss and crash at every boundary, idempotence, no stale activation, safe recovery without PID guessing |
| Quotas and resources | Actual FFS block/inode EDQUOT, process/memory/CPU/FD limits, reader lease and GC | Combined Git+draft+stage+generation quota, root metadata/global spool caps, fair admission/GC, no unbounded process or queue |
| Lifecycle | Real SFTP/receive-pack graceful drain, activation fence, lapsed vs suspended eligibility | Bounded cancellation incl. descendants, crash/restart, real account deletion/transfer, public responder requests and reader drain; preserve unrelated services |

## Remaining planning decisions

Choose coordinator form and trusted process ownership; exact draft/base and conflict contract; supported Git refs and initialization; recovery/repair UX and operation states; quota headroom and retention; publication event IDs and restore semantics. Decide these in the relevant Wayfinder tickets, not by treating fixture constants as policy. End-to-end tests remain release gates, not permission to deploy. Keep the research issue open until original required evidence is accounted for or explicitly deferred as implementation acceptance.
