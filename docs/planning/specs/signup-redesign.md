# Revised application and signup design — 9 December 2026

Status: Operator-approved design direction and eligibility; refined copy for review and implementation dependencies still open. Supersedes incompatible signup-and-account-page.md tier and question assumptions; not implemented. Canonical tickets #1282, #1332, #1322, #1331. Preserve legal gates #1251/#1261, actual registration #1312, pooled donations #1313.

## Agreed direction

Standard £20/year (1 mailbox); Organisation £40/year (up to 10); 5 GB and 20 active aliases per mailbox. Both include one external domain and Kyriakon subdomain. Applicant category independent of tier and domain; add family/household; managed instances by arrangement. Defer external domain, aliases, extra mailboxes and delegation. Distinct organisation and initial administrator usernames. Human review, bounded exact-name availability checking (superseding decision below). Preview derived addresses, not confirmation. Exact organisation namespace awaits #1323/#1326.

## Flow and privacy

Confidentiality undertaking and informational privacy notice before input; application -> provisional human review -> separate contract -> payment/setup -> activation. Exact sequencing awaits #1329/#1251. Never provision without valid public mail keys. Optional safe contact, private status link and acknowledgement. Open visible optional context; relevant answers may assist approval; no adverse inference solely from omission or non-Orthodoxy. No compulsory blessing, external clergy contact without consent, routine proof or private keys. Religious data subject to lawful basis, special-category/equality necessity and retention review; omit if not approved.

## Draft account copy

Who is this application for? An individual; A family or household; A parish; A monastery or religious community; An organisation or institution; A business. Which account would you like? Standard / Organisation. Preferred username: show username@kyriakon.net and username.kyriakon.net. Organisation: Preferred organisation username and Preferred administrator username; show organisation.kyriakon.net and proposed administrator@organisation.kyriakon.net (namespace pending #1323). No domain ownership question. All username fields initially blank (no autofilled values or implied availability). Show derived address previews only when the relevant input is entered; empty fields may have neutral format hints. Standard email remains username@kyriakon.net. Organisation email namespace is undecided: compare globally unique administrator@kyriakon.net with organisation-scoped administrator@organisation.kyriakon.net in #1323; do not promise either until resolved.

## Supported access and optional context

Operator confirmed free personal Standard membership for deacons, priests, bishops and tonsured monastics regardless of means, subject to human approval, lawful criteria and resources. Minor clergy do not qualify on ecclesiastical status alone, but may request support under other approved criteria. Organisation accounts are assessed on their own purpose and circumstances; a representative's clerical status does not confer free access. After optional Orthodox standing Yes, ask optional 'Are you a member of the clergy or a tonsured monastic?' No; Minor clergy; Deacon; Priest; Bishop; Tonsured monastic; Prefer not to say (blank allowed). Positive answers may invite support; never silently change tier/payment choice. Preserve optional referral, intended use, broad jurisdiction/location and other context; no required justification. Gifts separate.

## Shared contract and verification

Stable language-independent question/answer IDs; localised prompts, labels, instructions and errors; reviewed contract language/version; no external translation of answers. Shared Rust/TOML HTTP/Gemini/SSH validation, accessible no-JS paths, back/edit and clearing inapplicable answers. Existing drafts migrate or explicitly reconfirm; never reinterpret silently. Synthetic individual, household, parish without external domain, small business Standard, supported clergy, blank context, unsafe contact, name collision and key checks. #1335 already blocks on #1282; #1331 blocks #148. Review refined wording and resolve or explicitly hand off namespace and technical/legal gates before closure. Planning only.

## Visible application copy (refined wording for review)

### A little about you. *(optional)*

These questions help us get to know you and understand why you would like to join Kyriakon. Providing relevant information may help us approve your application.

All of these questions are optional, and you need not be Orthodox to apply. If any information is difficult or unsafe to disclose, simply leave it out.

Place this visible section after account selection, before membership. For faith No, ask 'Why would you like to be a member of Kyriakon?' For Yes, broad jurisdiction/location and optional clerical rank. Hieromonks/hierodeacons can select clerical rank; do not collect a second status. Only for eligible clerical/monastic answers and personal Standard applications, show: 'As part of our charitable work, we offer free personal membership to deacons, priests, bishops and tonsured monastics, regardless of their financial circumstances.' Do not show the personal offer as an Organisation or business entitlement; do not automatically select free access.

Membership choices: Paid membership; Supported membership (*reduced cost*); Supported membership (*free*). Italicise the support type, not the entire label. Do not request means evidence from clergy/monastics based on ecclesiastical eligibility. Optional support explanation, no adverse inference solely from blank answers. Applicant may choose paid access voluntarily.

## Approved section order

Confidentiality introduction; Your account; A little about you (visible, optional); Membership; Contact; Review application. Payment and technical setup follow provisional approval.

## Consolidated application preview — final review

Before fields: We understand that in some parts of the world, disclosing your religious beliefs or connection to the Orthodox Church may put you at risk. For this reason, most questions in this application are optional. Please share only what you feel safe sharing. You do not need to be Orthodox to apply, and you may leave any optional question unanswered. Your application will be treated in confidence.

Before applying, please read our applicant confidentiality undertaking and privacy notice. Present both before input; confidentiality is bounded by the reviewed undertaking and lawful compulsion. Do not combine privacy notice with consent. All question inputs start unselected/blank; examples are hints only. Required category, tier, applicable preferred names and membership choice; conditional safe-contact acknowledgement. Other context optional. Clarify religious questions refer to the representative personally.

### Membership and contact copy (proposed for final review)

As part of our charitable work, we offer free and reduced-cost membership. Supported places are considered individually, according to our charitable purposes and available resources. Link to Mission/supported membership information. Display annual price only for paid choice, italicise reduced cost/free. Optional support explanation; ordinarily no evidence of circumstances.

Email address (optional). If you provide an email address, we can use it to contact you about your application. You may leave this blank if you prefer not to be contacted by email. If omitted: After submitting your application, you will receive a private link through which you can follow its progress. Keep this link somewhere safe. Acknowledge: **I understand that if I lose my private application link, I may be unable to recover access to my application.**

Your application will be reviewed personally. No payment is required at this stage. Review answers before submission, permit edits, do not display hidden/inapplicable answers; preserve no-JS and shared protocol paths. Prototype only; status link creation/expiry/recovery and existing draft/key migration require implementation evidence.

## Abuse protection coordination (#1342)

Operator notified signup workstream of ALTCHA planning on 9 December. #1342 is already a native blocker of #1335; do not duplicate release gate. ALTCHA is a candidate subject to evaluation; no library choice or production integration here. Ordinary low-risk public GET remains static and challenge-free; follow #1342 selective first-party proof-of-work and server-side checks before costly submission/draft persistence, bounded challenge expiry/replay and rate limiting. No third-party calls, tracking, applicant content in challenge or claims of proof of humanness. Preserve low-power/no-JS accessible alternatives, SSH/Gemini parity of questions, safe private-link path and drafts; avoid mandatory external contact. CAPTCHA is not a question, and not an approval criterion. Keep manual review and legal/privacy/security gates. Test expiry/retry/back/edit, direct POST, alternative route, no external requests and absence of silent data loss during challenge. Challenge timing/UI and legal notice determined by #1342; prototype shows no real challenge.

## Final copy refinements

Use a colon after 'Your organisation’s website will be at:'; show a separate Website and Email preview for the initial administrator, not just the organisation website. Illustrative organisation-scoped email: administrator@organisation.kyriakon.net; proposed administrator website: administrator.organisation.kyriakon.net. Both administrator address conventions require #1323/#1330 validation before any public promise. Do not imply availability or prefill fields; use neutral format hints. The optional heading marker is italic and subdued (accessible contrast). Avoid em dashes in application copy: use parentheses for annual prices and supported membership types. The private-link acknowledgement is bold in full.

## Operator approval and required-field styling

Operator approved revised application copy and design on 9 December 2026, adding crimson (#7b1e26, Kyriakon accent) asterisks beside required field labels. Before fields: Fields marked with * are required. Mark applicant category, account tier, applicable username(s), membership choice and private-link acknowledgement only when external contact omitted. No asterisks on optional religious/context/support/contact fields. Use semantic required state and accessible labels, associated error messages and server validation; do not rely on colour alone. SSH/Gemini equivalent textual required markers; preserve shared question IDs. No autofill; blank initial values. This is design approval, not implementation, legal clearance or public release.

## Technical handoff

Current cross-protocol scope confirmed in #1282: HTTP, Gemini, SSH plain/full-screen; shared question definition, validation, assent and intents. #1351 owns common atomic admission/queue limits, HTTP ALTCHA additional, no mandatory browser proof on nonweb paths; #1349 owns account management, #1350 editor. Preserve #1342 abuse gate. Resolve organisation address/identity #1323, delegated publishing #1330, lifecycle and pricing #1329, keys/security #1341 and legal gates #1251/#1261 before implementing promises. Trace existing questions.toml, Rust validation, draft persistence, intent and approval drain; establish safe staged onboarding and migration. Synthetic browser/no-JS, Gemini and SSH flows, accessibility, cross-protocol admission, expiry, back/edit, hidden answer clearing and bounded allocation-status disclosure. Reconcile historical specs and shared glossary; final review of contractual text and optional special-category fields. Keep #1282 open pending evidence/handoff; no implementation or deployment authorized.

## Superseding decision: bounded name availability and reservation (11 December 2026)

Operator accepts limited allocation-status enumeration risk to eliminate avoidable manual clarification. Allow exact-name checks in HTTP, SSH and Gemini with shared validation and admission limits; adaptive HTTP ALTCHA when warranted (#1342), no mandatory browser proof elsewhere (#1351). Valid checks reveal only available/unavailable, not ownership, account state, reason or pending applicant details. No directory, bulk queries or unbounded keystroke requests. Local syntax validation, server-side rate limits and distinguish transient failures from unavailable names.

Checking alone does not reserve a name. On valid application submission atomically recheck and reserve all applicable names. If a conflict occurs, allow self-service correction without losing the draft. Hold through review and time-bounded approved onboarding; release rejected, withdrawn or expired temporary reservations subject to permanent address retirement/reuse policy. Bound quotas and lifetimes to prevent hoarding; exact limits, transactions and crash/retry/expiry semantics remain #1323/#1351 engineering work.

Apply to organisation, administrator, subsequent member and authorised alias allocations within permitted namespaces (#1328/#1349); preserve alias constraints and do not decide organisation email/website format. Test concurrent submissions, hoarding, expired and retired names, bounded enumeration and cross-protocol parity. Supersedes all previous no-availability-oracle decisions. Planning only; no live changes.

