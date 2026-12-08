# Bounded hearing execution contract

Mandatory for each neutral or adverse variant; coordinator owns progression. One hearing at a time, within approved global worker/provider concurrency. Before dispatch freeze the finite stage plan, exact routes, input hashes, per-stage request/turn/token/output and cost budgets, output paths and successor stages. No worker-to-worker chat, child spawning, autonomous retries, consensus loops or automatic retrials.

| Stage | Maximum submissions | Visible output ceiling |
|---|---|---|
| Framing and admission | One bounded check each | 1,500 words each |
| Blind opening | One per advocate | 2,000 words each |
| Issue submissions | One per advocate | 1,500 words each |
| Judicial examination | At most two rounds; one answer per relevant advocate | Five questions total per round, 300 words per answer |
| Rebuttal | One per advocate | 1,000 words each |
| Optional further rebuttal | At most one additional round total | 750 words per advocate |
| Closing | One per advocate | 750 words each |
| Determination | One | 2,500 words |
| Independent audit | One, plus at most one targeted correction pass | Structured claim dispositions |

Each advocate may request an extra rebuttal in its first rebuttal, identifying the disputed claim ID, material new point and need for reply. Judge grants or denies once; permit both parties equal opportunity to reply, only for novelty or procedural fairness and within the reserved allowance. No further request, reply-to-reply or new argument in closing. Independently verify newly offered authority in at most one bounded admission pass per variant; both sides see any admitted supplement. Unverified material is excluded from reliance.

Every substantive submission identifies claim IDs and deltas: new verified authority/pinpoint, material factual distinction, correction, concession, narrower interpretation or answer to a judicial question. Repetition is not novelty. If neither side contributes a material delta in a round, advance to closing, subject only to essential fairness questions within existing limits. Judge may record unresolved issues or insufficient evidence; consensus is never required.

Persist a stage ledger before and after each dispatch: scenario/variant, stage, role/run ID, route, input hash, output path, attempt count, remaining allowance, actual requests/tokens/cost (including auxiliary calls), status, permitted successor, novelty IDs and optional rebuttal ruling. Reserve before dispatch. Failed attempts consume allowance; compaction/quota failure never resets counters. Park on quota, mismatch, cap or missing evidence; resume only unfinished stages within remaining clearance. Extra attempts or repeats require approval.

Use concise scoped evidence packets, not full accumulated transcripts. Verify actual runner limits; coordinator admission limits and visible-output caps are not hard in-flight inference or billing caps. If a required runtime bound cannot be demonstrated, record limitation and obtain Operator clearance or leave stage blocked. No automatic restore or silent fallback. After determination and independent audit, allow one targeted correction of identified errors, preserve both versions, record unresolved issues and terminate. No reopened advocacy. Later changes use separately authorised Iterate. These are simulation controls, not assertions about real court procedure.
