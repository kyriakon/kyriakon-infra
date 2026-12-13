# Technical privacy claims and acceptance gates

7 December 2026; [research ticket](https://github.com/kyriakon/kyriakon-infra/issues/1257). Source/config review of d6bd0019c8dd22d15a0c33c8fa4b92e2befd1f75, not live verification. Read privacy.md, transparency.md, refusals.md, threat-model.md and shared glossary. Planning only; no real data, secrets, deployment or attack probes. Relative source paths below refer to that commit. Existing test code is evidence of intended coverage, not a fresh passing result. No independent subagent. Public findings confined to tracked architecture and proposed defensive gates.

## Evidence scale

G = narrow claim supported by source; A = conditional/partially evidenced; R = conflicting, overbroad or not evidenced, cannot publish as absolute. All require current release evidence; no live state inferred. Distinguish cryptographic inability (stored member mail under user-only key), ordinary isolation (least privilege) and contractual restraint (operator could alter future processing). No anonymity or universal immunity promise.

## 1. Mail and key custody

G: stored member mail design. openbsd/etc/smtpd.conf routes normal local delivery to LMTP; openbsd/dovecot/dovecot.conf:82 plugin; dovecot-plugin/encrypt-save.c:117-165 buffers message, refuses read/encryption failures and only begins backend save on ciphertext. kyriakon-encrypt/src/lib.rs:1-22 GnuPG public-cert encryption, rebuilds verified already-encrypted envelope, fails closed. Tests around 1261,1307,1347 cover wrapper sanitisation and invalid ciphertext. Need LMTP and IMAP APPEND/COPY/import/restore actual stack tests, missing/wrong key and failure/crash fixtures, scan stores/indexes/caches/temp/swap/logs with synthetic markers. No new C except existing plugin. No statement all paths proven from unit tests.

A: transport and spool. SMTP ingress and outbound relay process plaintext; queue encrypted with operator-held key (smtpd.conf Queue), not zero-access. TLS on submission/IMAP required; external SMTP opportunistic transport not E2EE. Separate apply AND bounce machine-read Maildirs (smtpd.conf actions); transparency and privacy mention only apply. Include DSN contents, failed delivery/retry, transient plaintext, notices and operator inbox exceptions. Test normal/error paths and TTL; no live samples.

A: keygen and public key identity. keygen/web/app.js:8-15 explicitly spike, not production evidence; local CLI/browser generation and public-only submission design. Verify shipping artefact and network/storage boundaries; never upload private key or recovery phrase, reject private key material on ingress; verify public certificate UIDs/comments and SSH key comments can identify user, warn before publication; WKD is public disclosure, not private directory, and static.toml:29-34 disabled by default pending release. Key refresh/rollback and client verification tested with synthetic keys; no claim forward secrecy or that operator cannot change future key/pipeline. Root/provider/VM snapshot can see live plaintext and runtime keys. Disclose recipient copies and endpoint risk. Source cannot prove actual key inventory. Refusals and transparency should use scoped stored-message wording only.

## 2. Application and sensitive data

R: current questionnaire already captures optional diocese, orders and hardship/intended use, conditional required monastic blessing (control/questions.toml:172-219); outside address optional (106-118), body fields include named organisation/domain/contact. No routine individual legal name/country field found. Proposed religious declaration not present; no new admission criterion approved. Do not require identifying references from vulnerable applicants. Article 9 and equality gates in #1256/#1271; avoid unnecessary free text, inferred religious labels, profiling or proof. Pseudonymity not anonymity.

Draft answers persisted in JSON map (core/src/store/draft.rs:21-45,112-123); live seven-day inactivity purge (drain/src/transitions/lifecycle.rs:5861-5910). Filed records, root review snapshots, copies and review mail (review.rs:107-195,199-255 and following) duplicate sensitive answers. Review subject includes username/token. 90-day purge code (lifecycle.rs:5347-5400,5504ff,5760ff) handles copies and joins, but malformed dates/records remain pending operator action, payment joins can survive. Not proof of deletion from operator inbox, backup, triage or journal.

R: review inbox and local triage. Shared glossary defines operator host and model sorting only; no model implementation located by grep triage/ollama/llm under control/scripts/openbsd. Operator mail and external reviewer routing must be included; not examined private device/config. No evidence for prompt/score retention, telemetry isolation, deletion or meaningful review. Prefer reference-only review notices and short-lived protected review store rather than duplicate every answer; subject should not contain capabilities or sensitive details. Proposals only; assess change against existing manual review contract. Test all three signup front ends with fabricated sensitive markers, confirm exact destinations/ACLs and no capture in URL, logs, mail subjects, AI outputs, crash files, backups beyond justified schedule. Confirm no automated eligibility profiling; test human approval, data minimisation, deletion and appeal. No new identity collection merely for safety checks.

## 3. Log minimization and backups

R: seven-day universal promise. openbsd/etc/newsyslog.conf rotates maillog/authlog/daemon/NSD and web logs daily with seven archives plus live file (approximate, not exact 168-hour bound). Base logs have other schedules; errors, capability URLs and source IP present. control/crates/handler/src/responder/connection.rs:17-25,79-121 and portal.rs:89-122 route/address/token logging. TLS and permissions limit readers, not retention; prefer suppressing capabilities and sensitive query/path fields entirely. Audit syslog duplication, archive modes, failed rotation, clock and downtime. Greylist and whitelist are distinct metadata stores; threat-model says four hours and about 36 days, verify runtime settings. Abuse script uses counts but per-account enforcement and operator alerts require separate retention; do not infer alerts anonymous.

Critical mismatch: scripts/lib.sh:94-106 backs up /home and /var/db/onboard; web access/error logs reside under /home/www/logs per newsyslog. scripts/backup.sh:276-313 invocation lacks explicit exclusions. Therefore tracked selection includes web logs and short-lived onboarding state in long-lived snapshots unless externally excluded (not verified). Privacy/transparency seven-day and 90-day absolute statements misleading without scope.

A: backup policy restic keep-daily 30 weekly 8 monthly 6, scoped host grouping (backup.sh:123-135), prune failure alerts, fixture tests:148-217. Relative retention policy not strict age ceiling under missed backups, historical host groups, copies or failures. Restore-test.sh:71-147 checks structure and ciphertext, not erasure reapplication or decryptability for each user. Backup key held by running host; separate restore host access, offline copy decided not proved, Custodian no key per glossary. Need inventory including operator backups, external monitoring/alerts, old snapshots, caches, temporary restores and legal holds. Proposed separate short-lived state from long retention; exclude transient logs and application content unless justified, verify backup completeness for essential account state. No deletion of held evidence or existing snapshots in this task.

Mandatory fixture: insert synthetic markers in each class; simulate rotations, missed backups, purge and restoration across retention boundaries and account deletion; assert expired live data absent, backup scope as documented, failure alarms, isolated restore not publicly serving or accepting mail until erasure/holds reconciled; test identifier reuse. Separate off-box age-bound evidence. Define retention from event, not snapshot date alone.

## 4. Web/Gemini, Git and publishing

G narrow source boundary: control/crates/static/src/resolve.rs:73-130 descriptor-relative no-follow regular-file checks, dot components refused; static.toml:15-27 distinct www/gemini roots and root-owned domain map. Tests exist in resolve.rs. SSH configuration and member-git-shell.sh describe SFTP chroot and restricted Git path/commands. sshd_config:37-46 records historical partial syntax test and pending manual deployment; wrapper comments 40-49 record unverified Git version floor. Recheck actual effective configuration on isolated OpenBSD; no root/operator deployment in this ticket. No claim all private Git encrypted: only pass payloads encrypted by client; filenames, history, commit authors/times/messages and arbitrary repo contents readable by platform. Verify no interactive shell, forwarding, cross-account file reads, public access to repository or export.

A: managed publishing still planning, map #1228 (private working tree and explicit publish, Git history, scoped PATs). PR #1250 feasibility research not proof of shipping; file not on reviewed main. Private drafts/history are access-controlled, not zero-access; only approved generations served. Test preview isolation and stale/partial publication, auth/token redaction, export and history purge; arbitrary member HTML/assets can introduce trackers, so platform no tracking distinct from user-published content. Do not silently expand operator inspection to drafts/private repos. Service-specific enforcement and export, no automatic mail loss solely for website issue; policy legality #1271/#1263.

## 5. Billing, export, deletion and providers

A/R: core/src/payments/ledger.rs:29-62 token plus dates, amounts, txid, intent and note; Stripe API script:1-33 session/account reference and subscription, processor data exists. Unlinking live account not proof ledger anonymous: joins via payment references, backups or provider records. Cash and Monero not equivalent to anonymity; no claim untraceable payments. Confirm minimised payment metadata, separate records, accounting TTL and provider agreements; validate no PAN stored, error/webhook/alert retention and export scope. Tax requirements #1256/#1263. External service list must cover actual DNS, certs, payment, backup/restore, monitoring and mail; public certificates/DNS/WKD and Git author metadata may reveal affiliation; advise users of public visibility.

A: core/src/account/export.rs:291-405 builds per-lifecycle records; 412-515 root-owned export directory, private bundle permissions and no-follow exclusive creation; exports outside www/gemini tree, encrypted email alternative. Tests at 789,841,934,1037. However answer excludes operator inbox and raw logs categorically, not a complete statutory SAR. Existing self-service export does not discharge nonmember rights or searches. Test unauthorised read/other lifecycle, no public serving, temporary files/cleanup/backup, encrypted fallback and identity verification without collecting private keys; manual rights route for excluded data.

A: scripts/delete-user.sh:15-35 coordinates daemon removal and drain cleanup; purge and username hold/journal separate. Validate deletion of account, key directory/WKD mapping, auth, website, capsule, Git, exports, tokens, notices and all logical copies; provider/recipient caches beyond control. 90-day username hold not guarantee against later mail to same address. Decide reuse safety and transparent notice; test no old access, stale links or records cross to next lifecycle. Restore should preserve deletion and legal holds; no blanket permanent deletion statement until verified. Root and hypervisor can inspect plaintext application records, ordinary repo contents, metadata and backup keys; no claim provider sees no mail. Contracts/processor roles #1256. Publish limits without sensitive operational details or real data.

## 6. Acceptance checklist (future work, synthetic isolated only)

- P01 stored mail: normal/failed SMTP and APPEND, no content markers at rest outside named exception; user decrypts own mail; keys never submitted.
- P02 retention: full log inventory and redaction, exact or qualified TTL, archive/rotation failures; no short-retention data in longer snapshots without declared exception.
- P03 application: all frontends, least privilege and copy inventory, real purge incl operator host/model/backups, no mandatory legal identity/profiling; lawful Article9 review before field change.

- P04 restore: fixture deletion/expiry/holds across snapshots, no resurrection or reissue leakage, isolated restore, verify provider and offline copy scope.
- P05 metadata: headers, SMTP and DNS, certificates/WKD, Git authorship, payment and public web visibility, no unnecessary identifiers or external analytics.
- P06 isolation: static/Gemini, SFTP and Git, export, distinct private managed worktree, activation and PAT scope; use publishing acceptance gates rather than duplicate them.
- P07 payments: provider receipt/webhook reference and ledger join/retention, no card data, no assertion anonymity absent documented reidentification risk.
- P08 rights: nonmember requests, logs and operator inbox, safe verification, no private-key collection; export not exhaustive, cleanup and data breach procedure.
- P09 release provenance: reviewed commit, CI outputs, isolated OpenBSD version/config/effective permissions, test logs redacted, operator attestation of actual deployment separately. No live inspection by agent. No claim test passed from existence of test function.

## 7. Handoff

Red claims block publication as written, not continued planning. #1259 define contractual promises/exceptions; #1263 reconcile notice/transparency/refusals/AUP and terms; #1261 evidence gates; #1258 lawful continuity/backup custody; #1271 religious eligibility. Cross-reference #1228 without altering it. No new implementation ticket without operator approval. Missing independent agent, no new tests executed; not full line-by-line security review, external operator-host config and supplier contracts not available, no production state verification. Existing tracked tests/historical comments not recent pass attestation. No private operational details, credentials or user records used.

## 8. Recorded test evidence (read-only)

GitHub check-runs API for audited commit d6bd0019c8dd22d15a0c33c8fa4b92e2befd1f75 reported success for encrypt plugin, shared mail parser, shell scripts, dependency advisories, terraform, control crate, script self-tests, keygen crate, control/request and control/resolve among its results. This is historical CI, not a fresh test or proof of deployed OpenBSD behavior. [Commit checks](https://github.com/kyriakon/kyriakon-infra/commit/d6bd0019c8dd22d15a0c33c8fa4b92e2befd1f75/checks).

[Publishing research PR #1250](https://github.com/kyriakon/kyriakon-infra/pull/1250) OPEN, head fc0f2c02434a1ab5792da1e9c10886c01d23d4a3, [acceptance evidence](https://github.com/kyriakon/kyriakon-infra/blob/fc0f2c02434a1ab5792da1e9c10886c01d23d4a3/docs/planning/research/publishing-security-acceptance.md) reviewed separately: isolated VM permanent identity drop, filesystem confinement, PAT revocation, session lease, sealed snapshot, Git and crash experiments, quota and graceful lifecycle drain. Integrated publishing acceptance remains required per that document, no implementation claim. No deployment, no CI rerun.

## 9. Claim matrix (status at audited revision)

| Claim | Source status | Release gate |
|---|---|---|
| Stored member content encrypted to client-held key | G narrow scope | P01 P09 |
| Cannot read any mail in any state | R transient, operator/DSN exceptions | qualify P01 |
| No private keys collected | A keygen spike, public-only design | P01 P05 |
| Seven-day raw logs globally | R backups/other logs | P02 P04 |
| All application text gone after 90 days | R copies and backups, unverified operator | P03 P04 |
| No legal identity required for individual signup | G questionnaire, not anonymous | P03 P05 |
| No tracking by Kyriakon | A audit all rendered assets, member content distinct | P05 |
| Private draft/repo unreadable to operator | R access control not crypto | qualify P06 |
| Client-encrypted pass secrets unreadable | A payload only, user responsibility | P06 |
| Billing records anonymous after unlink | R no proof | P07 |
| Account deleted and not resurrected | A live cleanup, restore gap | P04 |
| Complete SAR via export | R expressly excludes data | P08 |
| Providers cannot read data | R host/runtime and backup control | qualify P09 |

No source status certifies deployed state. CI checks and fixture evidence must be bound to the actual release.
