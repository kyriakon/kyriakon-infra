# Revised application and signup design — 9 December 2026

Status: Operator-approved direction with draft copy and explicitly open questions. Supersedes incompatible signup-and-account-page.md tier and question assumptions; not implemented. Canonical tickets #1282, #1332, #1322, #1331. Preserve legal gates #1251/#1261, actual registration #1312, pooled donations #1313.

## Agreed direction

Standard £20/year (1 mailbox); Organisation £40/year (up to 10); 5 GB and 20 active aliases per mailbox. Both include one external domain and Kyriakon subdomain. Applicant category independent of tier and domain; add family/household; managed instances by arrangement. Defer external domain, aliases, extra mailboxes and delegation. Distinct organisation and initial administrator usernames. Human review, no public name availability oracle. Preview derived addresses, not confirmation. Exact organisation namespace awaits #1323/#1326.

## Flow and privacy

Confidentiality undertaking and informational privacy notice before input; application -> provisional human review -> separate contract -> payment/setup -> activation. Exact sequencing awaits #1329/#1251. Never provision without valid public mail keys. Optional safe contact, private status link and acknowledgement. Open visible optional context; relevant answers may assist approval; no adverse inference solely from omission or non-Orthodoxy. No compulsory blessing, external clergy contact without consent, routine proof or private keys. Religious data subject to lawful basis, special-category/equality necessity and retention review; omit if not approved.

## Draft account copy

Who are you applying on behalf of? Myself; My family or household; A parish; A monastery or religious community; A business; An organisation or institution. Which account would you like? Standard / Organisation. Preferred username: show username@kyriakon.net and username.kyriakon.net. Organisation: Preferred organisation username and Preferred administrator username; show organisation.kyriakon.net and proposed administrator@organisation.kyriakon.net (namespace pending #1323). No domain ownership question.

## Supported access and optional context

Operator intends free membership for priests and monks/nuns. Existing clergy/monastic eligibility regardless of means remains subject to lawful criteria and resources. Proposal: after optional Orthodox standing Yes, ask optional 'Are you a member of the clergy or a tonsured monastic?' No; Minor order clergy; Deacon; Priest; Bishop; Tonsured monastic; Prefer not to say (blank allowed). Open: free access for minor orders/deacons/bishops and scope of personal entitlement versus Organisation. Positive answers may invite support; never silently change tier/payment choice. Preserve optional referral, intended use, broad jurisdiction/location and other context; no required justification. Gifts separate.

## Shared contract and verification

Stable language-independent question/answer IDs; localised prompts, labels, instructions and errors; reviewed contract language/version; no external translation of answers. Shared Rust/TOML HTTP/Gemini/SSH validation, accessible no-JS paths, back/edit and clearing inapplicable answers. Existing drafts migrate or explicitly reconfirm; never reinterpret silently. Synthetic individual, household, parish without external domain, small business Standard, supported clergy, blank context, unsafe contact, name collision and key checks. #1335 already blocks on #1282; #1331 blocks #148. Review wording and eligibility/namespace before closure. Planning only.

## Proposed visible application copy (not yet approved)

A little about you. — These questions help us get to know you and understand why you would like to join Kyriakon. Providing relevant information may help us approve your application. All of these questions are optional, and you need not be Orthodox to apply. Please share only what you feel comfortable sharing.

Place this visible section after account selection, before membership. For faith No, propose 'What draws you to Kyriakon?' For Yes, broad jurisdiction/location and optional clerical rank. Hieromonks/hierodeacons can select clerical rank; do not collect a second status. For clergy/monastics show explanatory supported-access note, not an automatic decision.

Membership choices (proposed public labels): Paid membership; Supported membership — reduced cost; Supported membership — free. Do not request means evidence from clergy/monastics based on ecclesiastical eligibility. Optional support explanation, no adverse inference solely from blank answers. Applicant may choose paid access voluntarily.

