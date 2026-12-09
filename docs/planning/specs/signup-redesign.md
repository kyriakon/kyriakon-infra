# Revised application and signup design — 9 December 2026

Status: Operator-approved design direction and eligibility; refined copy for review and implementation dependencies still open. Supersedes incompatible signup-and-account-page.md tier and question assumptions; not implemented. Canonical tickets #1282, #1332, #1322, #1331. Preserve legal gates #1251/#1261, actual registration #1312, pooled donations #1313.

## Agreed direction

Standard £20/year (1 mailbox); Organisation £40/year (up to 10); 5 GB and 20 active aliases per mailbox. Both include one external domain and Kyriakon subdomain. Applicant category independent of tier and domain; add family/household; managed instances by arrangement. Defer external domain, aliases, extra mailboxes and delegation. Distinct organisation and initial administrator usernames. Human review, no public name availability oracle. Preview derived addresses, not confirmation. Exact organisation namespace awaits #1323/#1326.

## Flow and privacy

Confidentiality undertaking and informational privacy notice before input; application -> provisional human review -> separate contract -> payment/setup -> activation. Exact sequencing awaits #1329/#1251. Never provision without valid public mail keys. Optional safe contact, private status link and acknowledgement. Open visible optional context; relevant answers may assist approval; no adverse inference solely from omission or non-Orthodoxy. No compulsory blessing, external clergy contact without consent, routine proof or private keys. Religious data subject to lawful basis, special-category/equality necessity and retention review; omit if not approved.

## Draft account copy

Who is this application for? Individual; Family or household; A parish; A monastery or religious community; An organisation or institution; A business. Which account would you like? Standard / Organisation. Preferred username: show username@kyriakon.net and username.kyriakon.net. Organisation: Preferred organisation username and Preferred administrator username; show organisation.kyriakon.net and proposed administrator@organisation.kyriakon.net (namespace pending #1323). No domain ownership question. All username fields initially blank (no autofilled values or implied availability). Show derived address previews only when the relevant input is entered; empty fields may have neutral format hints. Standard email remains username@kyriakon.net. Organisation email namespace is undecided: compare globally unique administrator@kyriakon.net with organisation-scoped administrator@organisation.kyriakon.net in #1323; do not promise either until resolved.

## Supported access and optional context

Operator confirmed free personal Standard membership for deacons, priests, bishops and tonsured monastics regardless of means, subject to human approval, lawful criteria and resources. Minor clergy do not qualify on ecclesiastical status alone, but may request support under other approved criteria. Organisation accounts are assessed on their own purpose and circumstances; a representative's clerical status does not confer free access. After optional Orthodox standing Yes, ask optional 'Are you a member of the clergy or a tonsured monastic?' No; Minor clergy; Deacon; Priest; Bishop; Tonsured monastic; Prefer not to say (blank allowed). Positive answers may invite support; never silently change tier/payment choice. Preserve optional referral, intended use, broad jurisdiction/location and other context; no required justification. Gifts separate.

## Shared contract and verification

Stable language-independent question/answer IDs; localised prompts, labels, instructions and errors; reviewed contract language/version; no external translation of answers. Shared Rust/TOML HTTP/Gemini/SSH validation, accessible no-JS paths, back/edit and clearing inapplicable answers. Existing drafts migrate or explicitly reconfirm; never reinterpret silently. Synthetic individual, household, parish without external domain, small business Standard, supported clergy, blank context, unsafe contact, name collision and key checks. #1335 already blocks on #1282; #1331 blocks #148. Review refined wording and resolve or explicitly hand off namespace and technical/legal gates before closure. Planning only.

## Visible application copy (refined wording for review)

### A little about you.

These questions help us get to know you and understand why you would like to join Kyriakon. Providing relevant information may help us approve your application.

All of these questions are optional, and you need not be Orthodox to apply. If any information is difficult or unsafe to disclose, simply leave it out.

Place this visible section after account selection, before membership. For faith No, propose 'What draws you to Kyriakon?' For Yes, broad jurisdiction/location and optional clerical rank. Hieromonks/hierodeacons can select clerical rank; do not collect a second status. Only for eligible clerical/monastic answers and personal Standard applications, show: 'As part of our charitable work, we offer free personal membership to deacons, priests, bishops and tonsured monastics, regardless of their financial circumstances.' Do not show the personal offer as an Organisation or business entitlement; do not automatically select free access.

Membership choices: Paid membership; Supported membership — *reduced cost*; Supported membership — *free*. Italicise the support type, not the entire label. Do not request means evidence from clergy/monastics based on ecclesiastical eligibility. Optional support explanation, no adverse inference solely from blank answers. Applicant may choose paid access voluntarily.

## Approved section order

Confidentiality introduction; Your account; A little about you (visible, optional); Membership; Contact; Review application. Payment and technical setup follow provisional approval.

