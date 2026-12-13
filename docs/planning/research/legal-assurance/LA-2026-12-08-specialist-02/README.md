# Specialist continuation and spend checkpoint

Baseline `LA-2026-12-08-01`, as of 8 December 2026. This is an append-only Generate evidence reconciliation, not a new wave of specialist first readings and not final independent citation verification. The [first reports, bounded checks and dissent](../LA-2026-12-08-review-01/README.md) are unchanged. [Claim dispositions](claims.md) and [individual coverage](coverage.jsonl) preserve group-level design provenance when public approvals do not specify separate text. An audit disposition describes the pinned record, not deployment. A cross-reference to a report does not assert that its reviewer saw the underlying code or instrument.

## Remaining research and separate release evidence

| Research ticket | Decisions / audit rows | Bounded work still needed for research acceptance | Later gate, not a prerequisite to closing research |
|---|---:|---|---|
| [Confirm tax, accounting, founder benefits and charitable trading](https://github.com/kyriakon/kyriakon-infra/issues/1290) | 50 / 9 | Verify operative HMRC mixed-trade, pre-trading expense, Gift Aid/XMR, VAT and OSCR accounts rules and date/threshold scope omitted from both reports. Different-family check of material statutory treatment. Preserve authority supersession and classify genuine royalty separately from remuneration. | Accountant/solicitor confirm actual tax status, activities, period, connected persons, independent valuations/terms and valuation/rights/settlement records. Prove GL reconciliation in isolation. |
| [Confirm Scottish charity law, governance and episcopal authority](https://github.com/kyriakon/kyriakon-infra/issues/1291) | 46 / 8 | Check the uncross-checked registration, naming, eligibility and dissolution rules and actual precedent text; preserve the dissent on general versus reserved reversal. Narrowly test role-based eligibility and governing-body action under adverse cases. No repeat of the s. 106 or s. 66 analyses. | Counsel to examine powers and statutory override against a concrete draft constitution, actual roles and quorum. Trustee and OSCR determinations remain external. Any material design change goes to the Operator. |
| [Confirm consumer, commercial, admission and public-content law](https://github.com/kyriakon/kyriakon-infra/issues/1289) | 49 / 33 | Classify each service under OSA including the email-only exemption and new reporting route. Check current free-supply consumer scope, Scottish speech/defamation, sanctions and applicable exceptions, without repeating the completed durable-medium or P3 checks. | Verify actual contracting entity and rendered intake, card/early supply/renewal and cancellation, sanctions/admission evidence, redress, continuity and mandatory foreign rights. |
| [Confirm Press copyright, publishing and fulfilment obligations](https://github.com/kyriakon/kyriakon-infra/issues/1293) | 46 / 9 | Check KJV territorial/edition sources without presuming permission, remaining digital deposit/accessibility/safety/overseas scope and VAT distinctions; do not rerun the print-deposit deadlines or POD rule. | Obtain actual rights chain, role/contract and product/territory-specific supplier and clearance evidence. Accountant to classify actual supply and tax points. |
| [Confirm technical privacy, continuity and financial evidence](https://github.com/kyriakon/kyriakon-infra/issues/1294) | 60 / 24 | Complete independent pinned trace of omitted deployment-config boundaries, delegated custody/restore, failure paths and historical CI applicability. Preserve claimed vs observed vs proposed distinctions. Propose specific isolated tests; do not run them here. | Technical owner to verify the released build/config and isolated synthetic acceptance of queue handling, rights, all copies, expiry after restore, revocation/recovery and ledger reconciliation. |

The [independent citation verification](https://github.com/kyriakon/kyriakon-infra/issues/1292) and [consolidation](https://github.com/kyriakon/kyriakon-infra/issues/1284) retain their native blockers. Existing bounded checks are usable evidence, not satisfaction of either downstream ticket. Professional or technical acceptance does not need to be completed to close a specialist research ticket, but the documented research and independence criteria do.

## Spend admission

[Usage record](usage.json) matches persisted OMP stats requests to the named worker transcripts and the original run records. Scope is the dispatch session through the existing privacy follow-ups. It counts cached input for the cumulative token limits in the [approved plan](../LA-2026-12-08-01/execution-plan.md). The dollars are recorded estimates, not invoices. Included Codex quota has a reference cost only. No provider invoice or credit/debit was checked. Values are rounded here; exact records are in the ledger.

| Allocation | Ceiling (USD) | Matched metered estimate (USD) |
|---|---:|---:|
| Privacy | 0.70 | 0.348896 |
| Accounting and tax | 0.55 | 0.374566 |
| Scottish governance | 0.65 | 0.920686 |
| Consumer and content | 0.55 | 0.357806 |
| Press | 0.55 | 0.186622 |
| Technical | 0.50 | 0.043759 |
| Citation verification, bounded work recorded earlier | 0.85 | 0.219736 |
| Consolidation, earlier editorial pass | 0.65 | 0.000000 |
| Probe allocation | 0.25 | 0.073775 |

The matched specialist, verification and consolidation estimate is $2.452071 of $5. Named work including probes is $2.525846. Another $0.007840 of DeepSeek session auxiliary activity cannot be assigned to a ticket from the records. The metered-route session estimate is $2.533685 against the $20 authorisation. Neither that difference nor any other ticket's apparent headroom can cover the governance overrun. No transfer is recorded.

The governance lead exceeded its $0.65 allocation by an estimated $0.270686. Each specialist also has at least one observed worker over its planned cumulative token ceiling, even before adding any unverified billed tokens. Two auxiliary `web-search` requests appear under the `codex` label in the privacy confidence worker, one under a different model, with a nominal combined $0.0483379. They are not approved specialist routes, not new independent readings and not included as verified API charges in the metered total. Preserve the original report. The privacy research relies on the separately opened primary sources, not the search outputs. A task result matching the named worker model does not prove that every auxiliary request used that model.

Pause new provider dispatch on material drift under the Operator's [manual-monitoring approval](https://github.com/kyriakon/kyriakon-infra/issues/1287#issuecomment-7521576939). To resume, reconcile the governance overrun and token limits explicitly without reallocating funds by inference. Require a runner that records admission and meter by named run and excludes unapproved auxiliary inference or fallback. Verify the exact Codex included-quota, DeepSeek V4.1 Flash and Gemini Developer API Neon routes before each new assignment. Keep the two-worker global limit and one worker per provider. If Codex is out of quota, independent DeepSeek evidence retrieval and Neon confirmation can be separately eligible after admission; they cannot replace a required Sol read. Do not release, launch mock hearings, change billing or reopen decisions.
