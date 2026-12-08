# Legal assurance evidence baseline

`LA-2026-12-08-01` freezes the public project record for Generate preparation. It is an inventory for review, not a statement that the evidence sustains the approved design. `manifest.json` hashes the three frozen data files. Retain this version unchanged and record approvals, later evidence and run output separately. `execution-plan.md` is the proposed budget and dispatch agreement. `preflight.md` records no-inference checks and the remaining gates.

| File | Contents |
|---|---|
| `manifest.json` | Baseline, data hashes, closed ticket links by source ID, counts, precedence and limitations. |
| `tracker-snapshots.jsonl` | Map body and the selected public issue bodies and decision comments as captured. GitHub issues remain the canonical decisions. Closed decisions and the signup refinement are included; agent work and approvals are absent. |
| `sources.jsonl` | Stable source IDs for tracker records, pull request heads, observed merge commits, file blobs, code and document snapshots, historical CI and provider documents. URLs extracted from the pinned research are candidates, not verified legal evidence; citations without URLs remain in the source documents. |
| `coverage.jsonl` | All 101 approved question IDs across the three design records and all 58 original audit row IDs, each initially unreviewed. `SCIO-Q43` and the signup decisions carry the later signup source pointer. |

For a pull request source, use `read_at_commit` and the listed `paths`; use `head_sha` for open pulls and `merge_sha` for merged pulls. The pull-request blob hashes pin the file contents. A GitHub test merge SHA on an open PR is not an approved input. Use the named historical tree for historic line citations and the current pin for change comparison. Do not run code or copy whole repositories into prompts. Fetch only named public Git objects, retain scoped evidence in a read-only local cache, and verify hashes on re-import. If a pinned revision becomes unavailable, record it as blocked instead of substituting `main`. The nested file and line references in the technical, document audit and ledger sources continue to refer to their named historical trees. Historical CI records GitHub check metadata, not current deployment or a fresh test. The source register also preserves the older, independently scoped publishing study as historic synthetic evidence, not integrated acceptance.

For evidence conflicts, the original approvals and later explicit refinements take precedence over earlier research recommendations. For observed behaviour code evidence and test evidence take precedence over draft language, within their demonstrated boundary. Use `Zero-access mail` for the stored form only and `Log minimization` for bounded retention, never for no logs. Use the pinned shared glossary for `Operator`, `Audit us`, `Custodian` and the distinction between statutory SCIO membership and service membership. The infra glossary defines `Member account`. Flag contradiction, do not edit wording or silently reopen decisions.

## Output records

Each execution revision gets a separate folder under `docs/planning/research/legal-assurance/` or an Operator-approved isolated equivalent. It references this immutable baseline and contains the following records. Store public and synthetic material only. Separate source-verified internal claims from evidence suitable for later public adoption. This folder contains no assurance results.

| Path | Required contents |
|---|---|
| `manifest.json`, `sources.jsonl` | Parent baseline ID and manifest hash; approved run input hashes, retrieved primary source versions, jurisdiction, retrieval/effective dates, status, authority type, pinpoint, extract or compatible paraphrase, limitations. |
| `claims.jsonl`, `coverage.jsonl` | Stable `C-` IDs, proposition type and status, source IDs, pinpoint, adverse evidence and applicability. Record one disposition or explicit unreviewed/not applicable reason for every decision ID and audit row. |
| `runs.jsonl` | Append run/attempt and predecessor IDs, ticket title and URL, stage, role, model requested and observed, context isolation, packet hash, output path, access, timestamps, billed tokens/cost/reservation, quota/reset if known and next stage. |
| `reviews/<ticket>/<run>.md` | Blind original, independent second reading, objections, replies and verifier report at separate paths. |
| `hearings/<scenario-id>/` | `record.md`, `submissions.md`, `transcript.md`, `determination.md`, `verification.md`. Freeze neutral and adverse histories separately. |
| `findings.jsonl`, `dissent.md` | Register below and separate challenge/reply/disposition log. A disposition does not delete the original report. |
| `proposed-redlines.md`, `changes.md`, `brief.md` | Proposed corrections only, immutable revision log, evidence gaps, outstanding professional questions and affected release gates. |

### Findings register

`findings.jsonl` begins empty. Use one JSON object per finding with fields `id`, `baseline_id`, `run_ids`, `affected_decisions`, `audit_rows`, `location`, `claim_ids`, `category`, `jurisdiction`, `as_of`, `evidence_refs`, `evidence_status`, `finding`, `impact`, `severity`, `confidence`, `proposed_correction`, `decision_impact`, `release_gate`, `owner`, `verification_criterion`, `status`, `dissent_refs`, `disposition_reason`. Use stable `F-` IDs and source IDs plus precise pinpoints. Mark unknown separately. Use critical/high for risks blocking the relevant gate; severity measures impact and does not inherit confidence. Proposed ownership is not an appointment. Dissent records the challenger, claim, sources, alternative interpretation, response and reasons; keep unresolved and minority reports. `accepted` means Operator-approved disposition, not compliance.

No empty run, hearing or review files are written as evidence. Initial tracker state and coverage remain frozen; future folders append their own records. Resume from the last verified stage and the ledger, rather than from a chat transcript or a copied model conclusion.
