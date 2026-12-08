# Technical evidence matrix

Reviewed code pin `d6bd0019c8dd22d15a0c33c8fa4b92e2befd1f75`. Independent source trace and proposed acceptance: [technical research](../LA-2026-12-08-technical-03/README.md) and [verifier checks](../LA-2026-12-08-verification-01/1292-V1.md), [custody verification](../LA-2026-12-08-verification-01/1292-V3.md). Planning sources are separately pinned (S-0023 and S-0031). Proposals below are not tests run in this workstream.

| Boundary | Present evidence | Release acceptance still needed |
|---|---|---|
| Save, keys and metadata (P01/P05) | Named Dovecot save wiring and fail-before-backend path traced; other methods, queue/DSN and routing remain distinct. | Isolated OpenBSD build, success and failure handling across supported paths, retained-copy and fixture decryption assertions; effective key custody and scoped public metadata. |
| Logs, applications and retained copies (P02/P03/P08) | Pinned source/audit records selected storage and separate reviewer/backup copies; account export is limited. | Inventory all copies, check time and error cases, holds, safe rights searches, expiry and beyond-use handling. |
| Recovery, service access and release provenance (P04/P06/P09) | Root redundancy is not split control. Current workflow outcome is not inferred from historical checks. Design requires a separately scoped institutional route. | Synthetic revoke/restore, independent copy and recovery, service-specific round trips, expiry/hold replay and matching build/config evidence. |
| Payments (P07) | Entitlement and mutable historical settlement evidence are not a reconciled general ledger. | Immutable, reconciled settlements and joins, refund and evidence retention, bounded roles and offline examiner access. |

Historical checks are evidence of the recorded runs only. The separate audit-draft workflow had a failed dependency-advisory job. No current vulnerability, exploitability, advisory resolution or deployed threat posture is inferred from those outcomes.
