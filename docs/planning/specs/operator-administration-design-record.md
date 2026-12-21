# Operator administration design record

[Prototype operator administration and application review interface](https://github.com/kyriakon/kyriakon-infra/issues/1370) · [Public release and adoption](https://github.com/kyriakon/kyriakon-infra/issues/1332)

The operator accepted the prototype direction on 21 December 2026 with a final layout adjustment in revision 7. Later clarifications take precedence. Production copy approval, legal and governance review, implementation and verification remain outstanding.

## Existing authority and handoff

| Existing path | Boundary for implementation |
| --- | --- |
| [Browser confirmation](../../../control/crates/handler/templates/decide.html) and [signed decision handler](../../../control/crates/handler/src/responder/decide.rs) | One application per confirmation. Preserve read-only link previews and require an explicit authorised submission. |
| [Operator CLI](../../../control/crates/admin/src/main.rs) and [signed decisions](../../../control/crates/admin/src/decisions.rs) | Approve, approve free or decline against the specific reviewed record. Keep payment reconciliation, notices and destructive maintenance commands independently authorised. CLI availability alone confers no browser permission. |
| [Review transitions](../../../control/crates/drain/src/transitions/review.rs) and [payments](../../../control/crates/drain/src/transitions/payments.rs) | The drain applies intents. Resolve stale or repeated submissions against its authoritative result. A filed decision, successful provisioning and confirmed payment are separate outcomes. |
| [Private status page](../../../control/crates/handler/templates/status.html) | Complete the applicant experience in [receipt and onboarding](https://github.com/kyriakon/kyriakon-infra/issues/1369). The new thread, contribution offers and shared administration screens are proposed behaviour. |

Before production work, reconcile the proposed actions with [privileged authentication](https://github.com/kyriakon/kyriakon-infra/issues/1353), [account recovery](https://github.com/kyriakon/kyriakon-infra/issues/1349) and [governance](https://github.com/kyriakon/kyriakon-infra/issues/1251). Start with a permission-checked read-only application queue. Exercise each write through the same service authority as the CLI, including conflicting decisions and unknown outcomes. Do not introduce browser access to member content or host commands.

## Launch

### Applications and decisions (Q1–10, Q13–15)

Use one shared inbox with minimal fields, outstanding replies and independently authenticated reviewers. Leave undecided applications open. No built-in rota. This revises the original claim and handover scope. Prevent conflicting decisions atomically across all paths. Show the consequences before confirmation, distinguish submitted, applied, stale, duplicate and unknown results, and keep payment and provisioning progress independent. Retain prefetch-safe signed links and CLI compatibility. Operator notification email carries no answers or attachments. Existing external copies need a separate migration and retention review.

Approve, request more information or decline. Use the private status page for questions and replies without attachments, including where there is no external email. Offer one reconsideration request within retention, preferably seen by another reviewer, subject to abuse policy.

Preserve applicant-selected account type. Separate membership, contribution and payment method. Standard £20 and Organisation £40 annually. Suggest quarter increments from free to full, allow a custom reduction. Reduce or waive at discretion, obtain agreement before increasing obligations and show final terms before acceptance. Support continues automatically with optional review. Personal Standard provision for deacons, priests, bishops and tonsured monastics is independent of means, subject to human approval and lawful criteria. Assess organisations separately.

### Notes and accountability (Q11–12, Q21–25, Q52)

Use two note types. Application notes and replies follow the existing 90-day application purge, with visible expiry. No routine extension or copy control. An initially empty account note may be entered at approval. Account notes persist until manually deleted or account closure. Attribute notes and minimise sensitive detail. Follow up and Watch are manual flags. Watch requires a concrete concern and persists until manually cleared. No new surveillance or automatic sanctions.

Retain a stable approving administrator identifier with the account even after application deletion or administrator departure. Keep minimal privileged action attribution, outcome and reference separately with purpose-specific access and retention. Never copy narratives or secrets into the log. Verify controlled cleanup and backup expiry without claiming deletion of outside copies.

### Charitable provision (Q16–20, Q24–25)

For awards select two independent ordinal assessments. Require an explicit value including unknown, with no scoring of personal worth, combined score or automatic decision.

| Value | Mission benefit | Financial hardship |
| --- | --- | --- |
| 1 | Limited identifiable contribution | No apparent difficulty |
| 2 | Modest indirect contribution | Minor burden |
| 3 | Meaningful contribution | Meaningful burden |
| 4 | Substantial direct contribution | Unlikely to afford without support |
| 5 | Exceptional contribution | Cannot afford |
| Unknown | Not assessed or insufficient information | Not assessed or insufficient information |

Operational reasons may include clergy or monastic provision, hardship, parish or missionary work, monastic community, isolation, persecution or disadvantage, education or charity, and other provision. Optional broad hardship categories include low or irregular income, unemployment, limited organisational resources, significant obligations, displacement or instability, economic or geographical disadvantage, temporary difficulty, other and unknown. No routine proof or extra applicant questions.

Record continuing provision automatically by financial year without annual reapplication. Keep broad beneficiary and necessary classifications, assessments, award and waived amount. Separate actual expenditure and dated accounting records. Keep administrator attribution distinct from beneficiary information. See trustee reporting below.

### Members (Q26–35)

Search membership, account, alias, managed address and domain. Nest organisation accounts and allow direct lookup. Filter by status, contribution, type and flags. Show permitted account, service, quota, domain, authentication method, public fingerprint, notice and billing summaries. Restrict application access separately. Exclude private content, secrets and new behavioural histories.

Support contribution adjustments, individual notices, closure, suspension and restoration with consequences and reasons. Prioritise outgoing mail and publishing restrictions. Restrict organisation-wide suspension. Keep immediate erasure and group removal CLI-only. Initiate approved recovery without displaying tokens or choosing arbitrary destinations. Retain ordinary organisation self-management. A separately authorised operator may exceptionally replace an unreachable administrator after verifying authority and recipient, with fresh authorisation, justification, attribution, safe notices and last-admin protection. Defer disputed authority. No credential, historical mailbox or contracting-party transfer.

### Payments (Q36–44)

Prioritise unmatched, partial, expiring, failed and refund exceptions. Support manual receipts including cash, confirmation of resulting entitlement, reconciliation with correction history, payment instruction resend, extensions of 7, 14, 30 days or custom date, and Monero subaddress assignment if still necessary. Separate waivers from receipts. Record refunds and settlement separately from actual disbursement. Automate ordinary reminders respecting contact preferences.

Include browser accounting CSV export at launch with appropriate financial period and separate permission. Distinguish receipts, outstanding amounts, refunds, paying and supported memberships, waived contributions, annualised projections and payment method totals. Full charity accounting stays external.

### Operations and notices (Q45–58)

Overview prioritises work, health and membership totals subject to permissions. Report last successful check and unknown or stale results. Cover mail, queues, abuse, authentication failures, reputation, disk and quotas, backup and restore tests, certificates, provisioning, key integrity, web, Gemini and Git. Show pending, delayed, failed and complete provisioning where evidenced. Retry only known repeatable actions. Share DNS diagnostics with members and permit rechecks. Keep abuse under Operations.

New, acknowledged and resolved alerts, with attribution and brief operational note. Keep critical problems visible until recovery. Retain independent urgent notifications and optional daily work summary. Allow pausing new applications and displaying public announcements. Keep infrastructure, technical queue controls, restore and shell outside the browser.

Include basic capacity reminders and the [upgrade path](../../runbook.md#how-much-the-box-carries). Initial warning and critical candidates for validation are data storage 70/85%, system 80/90%, backup 75/90%, sustained CPU 75/90%, storage runway 60/30 days, and sustained paging versus service degradation. Distinguish actual consumption and quota commitments.

Separate individual notices from scheduled or immediate member-wide plain-text announcements. Preview, audience count, test delivery, optional banner, delivery summary, rate control and duplicate protection. Include all members and basic membership targeting. Separate essential service messages from optional feature and news preferences. Honour safe contact restrictions. No tracking or recipient disclosure. Member mailing lists remain excluded.

### Permissions (Q1–2, Q59–65)

Principal operator, Administrator, Application reviewer, Treasurer, Technical administrator and Trustee presets with individually adjustable permissions. A broader preset replaces a wholly included lesser preset within the same scope and duration. Keep independent responsibilities separate. Trustee reporting requires an independent grant. No automatic infrastructure, CLI or MCP access. Exclude privileged MCP at launch.

Initially reserve administrator appointment, exceptional organisation handover, financial permission changes, mass announcements, identifiable financial exports, organisation-wide suspension and restricted audit access to the principal operator. Allow explicit delegation with expiry or permanent appointments. Maintain separate privileged sessions on existing accounts, mandatory second factor, hardware keys preferred, TOTP supported, no email-only recovery. Eight-hour maximum, 30-minute inactivity timeout, fresh action-bound verification for high-risk operations and immediate privilege revocation. Enable sign-out across sessions. Independent principal recovery follows governance arrangements.

### Trustee reporting (Q66–75)

Provide a separate, read-only trustee view throughout the financial year. Show membership and financial totals, breakdowns by broad beneficiary type, reason and award type, and separate distributions of both assessments including unknown. Display the rubrics. Distinguish waived contributions from receipts and expenditure.

Trustees may also inspect the full minimised report, one row per award for the selected financial year, including continuing provision. Include broad beneficiary type, structured reason, broad hardship category if supplied, the two assessments, award type and amount waived. Exclude beneficiary names, contact details, domains, location, account and application identifiers, precise dates, free text and permanent links back to an applicant. No routine access to applications, notes or payment histories. The report is confidential. Rare combinations may be recognisable in any jurisdiction. Q69–70 supersede the aggregate-only proposal and defer small-group suppression for reconsideration. No minimum group size in the prototype.

Allow trustees to filter by authorising administrator. Show who authorised each award, including the original support decision on automatically continued provision. Keep membership approval attribution independent. The trustee register has its own minimised CSV export including award authority.

Show administrators, permissions, temporary appointments and counts of admissions, declines, awards, suspensions, closures and exceptional organisation handovers. Summarise availability, backups, restore tests, capacity, significant incidents and unresolved issues. Restrict security detail. Keep raw logs and individual investigations outside this view.

Provide printable summaries and aggregate CSV at launch. Preserve approved year-end summaries with corrections by addendum. Keep identifiable accounting exports under the separate finance permission.

### Interface and prototype (Q76–86)

[Open revision 7](https://github.com/kyriakon/kyriakon-infra/blob/e4d50711746975cff22eade5e527684b630e0960/docs/planning/prototypes/kyriakon-administration-v7.html) by downloading the standalone HTML and opening it in a browser. The header’s Prototype controls (Demo on mobile) switch roles, layouts and simulated failures. The controls start collapsed. Reload to restore the fictional examples. All controls are local simulations. CSV downloads contain only the demonstration records and any input entered during that session. Use synthetic data only.

Use the publishing prototype's Settings typography, colours, masthead and rules with labelled icons for scanning dense controls. Always identify Administration or Trustees. Show the sections permitted for the active role. On phones, collapse navigation, stack records and present the inbox alongside review through a selector.

Start with oldest outstanding applications and distinguish replies, pending decisions and recently decided records. Use one shared record for layout A (single page), B (answers and controls side by side), and C (inbox and selected application). The operator selected C for revision 2. Keep A and B available in the prototype for comparison. Reveal award fields for reduced or free access. Show anchored radio choices with no score default. Confirm the affected account, contribution and consequence before acting. Show a result and an explicit next step. Never advance or bulk approve automatically.

Member navigation separates the summary, organisation accounts where applicable, services, payment arrangements, notes and consequential actions. Keep operational detail separate from the trustee view.

### Revision 2 decisions

Open on an action inbox. Give time-sensitive problems prominence, then show work the current administrator can act on. Link each item directly to its relevant screen. Count an applicant reply once as part of its application. Keep waiting applications available separately. Put service health and membership figures alongside the work on wide displays and below it on phones.

Show the payment rail for receipts, outstanding payments, refunds and ledger exports. Use the latest receipt rail for the member summary, falling back to a known intended rail before payment. Mark unselected rails explicitly. Show the remaining amount when recording partial payments. Preserve each historical transaction’s own rail.

Keep account notes visible and editable across all tabs in the member detail view. Use a sticky side panel on wide screens and a compact panel above the content on narrow screens. Show recent notes first and keep application notes separate. Retain the full-screen density of revision 1 while reducing repeated actions and secondary controls.

### Revision 3 decisions

Keep the Inbox focused on work requiring attention. Record payments in Payments or from the relevant payment detail page.

Show Adjust contribution beside each actionable request. Preserve the amount offered and show the proposed annual payment and waiver when granting support. A full-price offer can be reduced to a partial annual contribution or waived completely. Leave the account type intact. Only supported awards need a reason and two assessments. Keep the higher-contribution agreement step.

Move the financial summary into Reports, visible to operators with payment permission. Show net receipts, outstanding contributions, membership mix, support, payment rails and the annual outlook. Keep the trustee register and its permission separate. The prototype also offers a hypothetical break-even estimate using operator-entered costs. This is a design option for review.

### Review exercises

- Start with theo, who offers £20. Choose Adjust contribution and reduce the amount to £5. After confirming, verify that annual contributions increase by £5 and the waived amount by £15 while net receipts stay unchanged.

- Approve stbrides with a reason and two assessments. Check the account, then select Trustee and inspect the award register and export. Compare with the ordinary paid application for theo.
- Ask an applicant for information. Simulate a reply using the private status page, then test a decline and one reconsideration. Try a higher contribution and find the offer under Pending.
- Select stale, pending or unknown decisions. Confirm that the simulated submission does not provision a duplicate account. Check the pending result before retrying.
- Review stanselm's administrator handover, record a cash payment, inspect newmill's provisioning exception, preview a service notice and test a temporary administrator appointment.

The prototype uses a fixed demonstration date. It does not run authentication, timeouts, deletion schedules, scheduled deliveries, real payment processing or production authorisation. Simulated reconciliation demonstrates copy and navigation only. Verify each independent privileged action, concurrency, persistence, retention and recovery against the real services before release.

### Revised Q87–97 · Email correspondence and the scope of support

The revised round supersedes the earlier proposed browser conversation system and overlapping question numbers. These decisions apply after prototype revision 3. See [Personal support by email](../research/operator-correspondence.md) for the cost comparison, dependencies, public wording and example replies.

At launch, make documentation the first point of help, with ordinary email clients and a searchable set of editable, Git-maintained templates. Investigate service faults, account access failures caused by the platform, payments and administrative matters. Routine configuration, usage, design and third-party questions normally receive a relevant guide or a brief explanation of scope. Extra individual assistance is discretionary. Make it easy to report a fault. No tuition, custom work or response-time guarantee.

Use a shared support address with individual authentication, visible named replies, internal attribution and revocation. Shared support correspondence is limited to the principal operator and authorised full administrators. Lesser roles and trustees do not inherit it. Publish a small portrait, approved biography and individual address for each administrator subject to safety considerations. Personal correspondence stays separate. No support assignment, chat or ticket system. All applicants use the private status page for conversation, including those who give an email address.

Use Inbox, Awaiting reply, Flagged, Sent and Archive with ordinary client semantics where possible. Keep notes account-wide. Provide relevant account context to authorised administrators. Sender matching is a hint only. Delete each ordinary shared support message 90 days after its own receipt or sending. Keep application and special-purpose evidence retention independent.

Defer browser mail. Use native email at launch. The [local triage research ticket](https://github.com/kyriakon/kyriakon-infra/issues/1385) is post-launch and grants no model access or authority to send.

### Q98–103 · Templates and email retention

- Q98. Offer Templates to authorised support staff. Revision 6 opens Correspondence on Messages for those handling applications. Keep Announcements in the same section with a separate permission. An administrator delegated only announcements sees only that tool. Keep the main Inbox focused on actions the dashboard can verify.
- Q99. Investigate [Thunderbird templates after launch](https://github.com/kyriakon/kyriakon-infra/issues/1386). Compare time and errors against ordinary copying before committing to an extension.
- Q100. Expiry applies to each incoming and outgoing shared support message individually. Replies, flags and moves never renew an older message. The rule covers support mail only. Verify live and restored stores independently.
- Q101. Use the mail client's Inbox for outstanding replies, Awaiting reply for the sender's next step and Archive for completed matters. Flagged is a view across folders. Check shared Sent before replying. Reading never completes work.
- Q102. Maintain editable plain-text templates with the guides in Git. Preserve individual sender attribution even if a mail client supplies the signature. Never include application or account notes automatically.
- Q103. Reply personally to redirect a misplaced support request. Let the correspondent decide what to share with the team. Never forward automatically.

In revision 4, search for DNS, select Connect a domain, edit the greeting and copy the result. Switch to Administrator to try a different signature and check that announcements are absent by default. Switch to Treasurer to check that template access disappears. The 14 sample replies and example URLs are embedded for offline use. The prototype neither connects to a mailbox nor sends or deletes messages.

### Revised Q104–111 · Private application messages

**Decision.** The applicant and the operator can each begin and continue one conversation on the private status page. The operator can reply from the application review or Correspondence. No personal email exchange, email composition button, forwarding or mailbox copy for this workflow. Member support remains a separate email service.

When an operator posts, send a generic notification if the applicant supplied a permitted external address. Leave out the private link, application details, quoted content, author and message text. People without an address can use the same conversation. Display a reminder to keep the link private. Anyone holding it can read and write here. Never echo the address, original form answers, scores, notes or internal identifiers on the page.

Delete every message, its author association and its notification state with the application at its original 90-day deadline. A new reply never restarts that clock. A message written on day 89 therefore has one day left. Remove the conversation even after approval. Do not copy any of it to the member, decision log, CSV exports or trustee reports. Retain the separate approval attribution and independently entered account notes. External notification copies are outside the application purge.

**Access and closure.** Principal operators and full administrators with application review permission can see and post messages under their own names. This grants no mailbox permission. A restricted reviewer cannot open the thread or decide an application with an outstanding applicant message. Either party may write while the application is open, including during a contribution offer. Final decisions close writing. The existing one-time reconsideration can reopen the same application before expiry. This does not extend the status link's separate lifetime.

The last message from an applicant puts the application in Messages and surfaces one action in the operator inbox. Opening the page does not clear it. A reply or decision clears it. A question can pause a decision until the applicant answers. Resume review if an answer is no longer needed. Keep the thread plain text with no attachments, assignments, read receipts or additional note type.

**Production checks.** Verify that an expired or invalid capability cannot reveal a thread, and that page loads cannot post messages. Apply the same expiry and access checks to every supported client. Reject stale writes and duplicate submissions. Save the message independently of email delivery, retry only the generic notice and cancel pending notices on expiry. Verify logs, queued jobs, caches, restored backups and the purge. Protect the notification path against repeated sends. A notification must never carry the private capability or let an email reply change an application.

**Try revision 5.** Open theo and select View as applicant. Post a question, return to review, reply and inspect Email preview. Compare stbrides without email. Put a note on the application and confirm it is absent from the applicant preview. Open Prototype controls on that application and choose Simulate expiry. The fictional application and thread disappear together. Reload to reset the demo.

### Revision 6 · Application messages across the dashboard

Show a separate action for each applicant awaiting an operator response on the main Inbox. Display the applicant handle and time, keeping the message text out of the general work list. Repeated messages update that action. Reply opens the selected conversation in Correspondence. Show the same action under the Applications and Correspondence filters. Once an operator replies, clear the action. Return the application to normal review unless the operator chose Wait for reply.

Open Correspondence on Messages for authorised application operators. Show the conversations needing replies first. Keep waiting, answered and closed threads available until application expiry. On narrow screens separate the list and the thread. View application opens the same record with the decision and notes. Keep support email templates and announcements under their own permissions.

Use an inline reply field on both operator views and the applicant page. Keep the previous exchange visible while writing. The operator can inspect the generic notice where enabled. All three views use the same application data and deadline. No second inbox store, email transcript or additional retention schedule.

**Try revision 6.** In the main Inbox, open Message from stbrides. Reply and check that the action disappears while the thread remains under Correspondence. Select View application, then View as applicant. Send two messages and check that only one action returns. Simulate expiry from the application and confirm that both lists lose the conversation.

### Revision 7 · Support reasons

Use two columns of independent checkboxes for support reasons in application review and contribution changes. Fall back to one column in narrow forms. Keep the list in reading order and retain selections when collapsed. This changes layout only.

## Later or deferred

Post-launch candidates include browser membership migrations, advanced template and targeting tools, workload analytics, historical graphs, detailed forecasting and case management. Revisit application claims, assignment expiry, formal review statuses, second opinions and exceptional identifiable trustee review only if needed. No routine trustee access to original applications.
