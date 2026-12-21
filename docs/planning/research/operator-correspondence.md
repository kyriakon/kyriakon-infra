# Personal support by email

[Operator administration and application review](https://github.com/kyriakon/kyriakon-infra/issues/1370) · 21 December 2026 · planning only

## Recommendation

Start with ordinary mail clients, named replies from a shared support address and short, editable responses linked to the documentation. Keep the administrator dashboard useful while the mail client is closed. It can provide account lookup, diagnostics and a template picker without receiving message text or keys. Only offer an inbox counter if it accurately represents outstanding work.

A plaintext-only email view with a reply box sounds small. It still has to handle decryption, individual authority, receipt and reply history, hostile messages, partial delivery and deletion. Defer browser mail. Evaluate a native client integration first.

## Public copy for review

### Help from Kyriakon

We’re a small team, and we answer our own email. If you need help setting something up, please start with our guides. They cover the questions we hear most often and leave us more time to put things right when a service fails.

If something appears to be broken, please write to us. Tell us what you were trying to do, what happened and which step in the guide gave you trouble. If you can’t sign in, you can still email us. Please leave out passwords, recovery codes, private keys and private correspondence.

We can investigate problems with Kyriakon, your account or a payment. We have limited time for individual tuition, website design and help with other software.

The administrators listed below share the support mailbox. Whoever replies will sign their name. For a personal message, you can write to one of us directly.

Use approved portraits, names, biographies and individual addresses. Link directly to relevant guides and provide the shared address in plain text. Never require proof of having read the documentation before accepting a fault report.

## Launch workflow

1. A member writes to support@kyriakon.net. Authorised operators read it with their own credentials. Keep direct personal messages separate. The public address is a proposed service address, not evidence of provisioning.
2. Inbox means an administrator owes the sender a response. Awaiting reply means the sender has the next step. Archive means no action. Sent holds the shared reply. Flagged can be a view across folders. Opening a message alone never resolves work. Check the latest reply before sending. Two simultaneous replies remain possible in ordinary clients.
3. Use the sender address as a lookup hint only. Show account-wide notes only to an authorised administrator who has selected the right account. Require the normal independent verification for protected requests. Never pass a subject or message body in a dashboard URL.
4. Search Git-maintained templates by task. Copy plain text into the current reply, edit it and sign it. A client integration may insert a draft where available. Preserve the original reply headers. Do not insert account notes or entire quoted histories. A missing guide should produce a documentation task.
5. Use the administrator’s approved public name with the shared address and a personal signature. Keep the authenticated submitting identity distinct from the visible name. Verify accepted senders and associate the submission with the individual through minimal approved evidence, without logging bodies, recipient lists or a browsing history. A typed signature alone proves nothing. Keep future replies in the shared mailbox.
6. Keep all application conversations on the private status page. When an operator posts, use a generic email notification where permitted. Omit the link and all message content. See [the application message decision](../specs/operator-administration-design-record.md). The entire thread expires with the application. Public support, administrative announcements, personal correspondence and formal complaints have different purposes.

### Example reply drafts

Replace the bracketed fields before use. The guide catalogue should map stable identifiers to reviewed URLs. Check links before releasing templates.

**Getting started**

Dear [name],

Our [guide] walks through this setup. Please start there. If a step fails, let us know which one and what you see on screen, leaving out any private details.

In Christ,\
[administrator]\
Kyriakon

**A service may have failed**

Dear [name],

Thank you for letting us know. Could you tell us roughly when this happened, including your time zone, and which service you were using? A short description of the error is enough. Please keep any private messages, passwords and keys to yourself.

In Christ,\
[administrator]\
Kyriakon

**A request beyond ordinary support**

Dear [name],

We can help you check that publishing works. Our small team has limited time for individual design work. The examples in [guide] should help you make that change yourself.

In Christ,\
[administrator]\
Kyriakon

## What already exists

- [Threat model](../../threat-model.md#zero-access-mail) and [Dovecot configuration](../../../openbsd/dovecot/dovecot.conf) describe encrypted storage on delivery and IMAP APPEND. Subject, body, headers and threading belong on the authorised client. The default configuration does not establish multi-reader delegation.
- [Submission configuration](../../../openbsd/etc/smtpd.conf) checks authenticated sender addresses. Verify shared From permissions, public display names, revocation and attributable replies together. Sending through the shared identity and saving an encrypted Sent copy are distinct operations. A failed save must never automatically resend an accepted message.
- [Shared mailbox contract](https://github.com/kyriakon/kyriakon-infra/issues/1325) is open. Demonstrate independent access, no earlier mail for new readers and no future mail for revoked readers. Test sent copies, key changes, concurrent changes, account removal and authorised clients. An ACL is only one part of this work. Never share a password or export another administrator’s private key.
- [Existing triage research](zero-access-and-local-decision-models.md) covers an operator’s own mail. [Shared support triage](https://github.com/kyriakon/kyriakon-infra/issues/1385) is a separate post-launch investigation. No model needs correspondence access at launch.

## Retention and handover

Delete each ordinary shared support message 90 days after its own receipt or sending. A reply on day 89 has its own 90 days. The original is still due on day 90, even when unread, flagged or in an open exchange. This supersedes conversation-based expiry. No thread reconstruction or decryption is necessary to decide the deadline.

Use a trusted receipt or submission time. Preserve the original deadline across moves, copies within the managed mailbox, delayed Sent saves and restores. Verify how the deployed server handles mailbox save dates before relying on age-based expunging. Test the day-89 example with a folder move and a restored copy. Keep a failed cleanup visible to operators without logging correspondence. Avoid quoting earlier messages by default since each new quotation is another copy.

Test Inbox, Archive, Awaiting reply, Sent, drafts, trash, caches and restore procedures. Distinguish live-store deletion from backup expiry and copies already outside organisational control. Keep application purge, formal complaints, accounting evidence and permanent account notes separate. Never use flags or account notes to archive messages.

A new administrator may receive further replies containing quoted history even without access to old mailbox items. Have existing authorised staff finish sensitive open cases or hand over only the minimum next action. Avoid automatic forwarding of personal mail.

## Thunderbird investigation after launch

[Research ticket #1386](https://github.com/kyriakon/kyriakon-infra/issues/1386) belongs to [the release map](https://github.com/kyriakon/kyriakon-infra/issues/1332). Start with the same fictional tasks in each trial. Use a routine setup question, an ambiguous payment and a personal enquiry. Compare elapsed time to a correct draft, wrong identities, missing signatures, unnecessary quotations and extra access. Include update and troubleshooting time in the decision.

1. Establish the baseline with [the prototype template picker](https://github.com/kyriakon/kyriakon-infra/blob/e4d50711746975cff22eade5e527684b630e0960/docs/planning/prototypes/kyriakon-administration-v7.html) and an ordinary mail client. Select a template, edit, copy and paste into the existing reply. The administrator checks recipients, identity, links and quoted history before sending.
2. Review [Quicktext](https://services.addons.thunderbird.net/en-GB/thunderbird/addon/quicktext/) as a candidate. Check permissions, source, supported versions, update provenance and template import before testing in an isolated synthetic profile.
3. If warranted, test a local [compose toolbar action](https://webextension-api.thunderbird.net/en/mv3/composeAction.html) with a bundled catalogue and user-triggered copy. Check the actual permissions required. Direct insertion would add access to drafts through the [compose API](https://webextension-api.thunderbird.net/en/mv3/compose.html). Avoid send authority, mailbox indexing and remote services. Check the selected identity, quoted text, signature, undo and encryption choices after insertion.

Use one reviewed Git catalogue for the dashboard and any client package. Check links to the relevant guide sections during release. Keep ordinary copying available. Decline a custom extension if time saved is small or the required access is disproportionate. No extension has been installed or approved.

## Incremental engineering estimate

These are planning ranges for one engineer in focused person-days, assuming a tested shared mailbox, an existing administration login, reviewed templates and supported clients. No supplier quote, external audit, live operations or cost of implementing the shared mailbox itself is included.

| Option | Extra effort | What it buys |
| --- | ---: | --- |
| Launch with a normal mail client | 3–6 days | Starter templates and links, signatures, folder conventions, client checks and onboarding |
| Launch template picker | 2–4 days | Search, personalise and copy templates with reviewed guide links, no mailbox access |
| Synthetic browser evaluation | 1–2 days | Test whether reading and replying inline actually saves work |
| Isolated, deployable email client | 25–45 days | Narrow text-only reader and reply tool, breakdown below |

The last figure is a separate build estimate. A safe, independently distributed client that already handles mailbox decryption and key custody is a prerequisite. If none is available, re-estimate after proving that architecture. No assumption that adding an iframe, a server-held service password or a generic mail bridge solves this problem.

| Component | Days |
| --- | ---: |
| Validate isolated client boundary, key handling and reader lifecycle | 4–8 |
| Folder synchronisation, local threading and shared flags | 5–9 |
| Safe text rendering, template editing, named replies and encrypted Sent | 6–10 |
| Failure recovery, revocation, retention and attribution integration | 4–7 |
| Synthetic interoperability, accessibility, threat review and regression tests | 6–11 |

At an illustrative £400 per day the last option costs £10,000–£18,000 in engineering time. At 25 replies per week and one extra minute saved per reply, the benefit is about 22 hours a year. Even the low estimate at seven hours per day takes about eight years to recover at that volume, before maintenance. Measure the incremental saving over templates using synthetic tasks or voluntary aggregate timing. Do not track staff reading behaviour.

## Browser boundary for a later prototype

The privileged dashboard must not render raw inbound HTML, fetch remote content or hold a mail private key. Prototype selected-message access using synthetic data only. Prefer a separate, independently installed and verified local mail component with its own mail authority, a restricted display surface and explicit send confirmation. Browser origin isolation alone does not prevent the server distributing altered decryption code. Do not turn a mail viewer into an arbitrary privileged action endpoint.

Limit the first evaluation to text, sender, subject, thread, reply, shared state and template choice. A message cannot authenticate its sender for privileged actions. Show unavailable history, stale drafts, lost rights, send outcome unknown and Sent-copy failure explicitly. Compare against opening a native client. Defer HTML, attachments, global search and background indexing.

### Technical references

- [Dovecot ACLs](https://doc.dovecot.org/2.4.5/core/plugins/acl.html) and [mailbox autoexpunge settings](https://doc.dovecot.org/latest/core/summaries/settings.html). Confirm syntax and behaviour on the actual OpenBSD package before implementation.
- [IMAP message flags](https://www.rfc-editor.org/rfc/rfc9051.html#section-2.3.2) and [mail originator fields](https://www.rfc-editor.org/rfc/rfc5322.html#section-3.6.2).
- [OWASP guidance on rendering untrusted content](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html).
