# Confined publishing: isolated OpenBSD evidence

Partial research for #1243; not an implementation approval.

## Scope
Model C, native Git push on the existing Git SSH service, separate site.git, automatic browser/MCP commits, History tab. PAT-only authorization with explicit optional no expiry; no OAuth. See #1228, #1234, #1242, #1247 and #1248. No live changes.

## Observations
- OpenBSD 8.0 GENERIC.MP#2 amd64 QEMU, existing repository CI VM action v1.4.9. Disposable fixtures, UID/GID 20001.
- Kernel probe: https://github.com/kyriakon/kyriakon-infra/actions/runs/47576322285 (8dab5b3). All seven reported checks passed. Permanent UID/GID drop, group restriction, chroot/cwd reset, inherited descriptor closure, locked unveil, denied private file and traversal access, SIGABRT on socket and exec, member-owned replacement, hard 4096-byte RLIMIT_FSIZE enforced by SIGXFSZ. Pledge: stdio rpath wpath cpath.
- Quota probe: https://github.com/kyriakon/kyriakon-infra/actions/runs/47576489870 (4fcf834). Disposable 32 MiB FFS2 vnd. Hard 128-block limit; EDQUOT observed, member blocks 8 to 120, inodes 2 to 3. Old public file unchanged; removing staging restored quota. Inode exhaustion not tested.
- Git trial: https://github.com/kyriakon/kyriakon-infra/actions/runs/47576919182 (2538b6f). Git 2.55.0 reached the receiver but failed opening fixture /dev/null (Device not configured). No successful push. This is a harness failure; Git confinement not established. Local pipe transport only, not SSH. Config/HEAD write/unlink checks preceded exec; ref policy not proved.
- Initial kernel build failed owing to a corrupted transferred source line; corrected in 8dab5b3 and rerun successfully.

## Remaining gate
Actual fixed doas entrypoint and independent trusted grant/lifecycle validation (expiry, explicit never, revocation, site/account generation, UID reuse); two members and own-domain fixtures; real SSH 2222 plus concurrent SFTP; native Git receive/import with protected metadata, separate pass regression, no arbitrary exec or private data access; bounded pack expansion, CPU, memory, processes, descriptors, wall clock and quota including quarantine/history; race, crash, cancellation and cleanup; automatic commits and History. SFTP writers do not automatically participate in publication locks; no global atomicity claim. No production code or deployment approved. Keep #1243 open.

## Reproduction
Source probes in publishing-vm-1243/. Inspect run-pinned commits for the temporary dispatch-only CI definitions; the normal checks workflow is restored before review. Run only in disposable OpenBSD VMs. No new production dependencies.
