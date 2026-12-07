# Legal identity, jurisdiction and operator classification

Date: 2026-12-07. Research for [Wayfinder ticket 1252](https://github.com/kyriakon/kyriakon-infra/issues/1252). Preliminary legal research for solicitor review, not legal advice. No deployed infrastructure inspected. Recheck law, commencement and national implementation before launch.

## Conclusion

Treat Kyriakon as an Investigatory Powers Act 2016 (IPA) telecommunications operator for mail and conservatively for member hosting/Git. Small-operator exclusions are narrow and conditional. SCIO status changes the contracting person, not the tests for regulated services. Separate Press obligations from digital services without assuming legal ring-fencing.

## Factual baseline

Current [terms](../../terms.md), [privacy](../../privacy.md) and [AUP](../../aup.md) describe a UK sole trader under Scots law, SMTP/IMAP, HTTP/Gemini hosting, private Git, custom domains, managed instances, free accounts and multiple payment rails. Privacy notice identifies German hosting and Stripe; [government threat research](government-threat-actor.md) identifies DNS/provider exposure. These are documentary, not deployment evidence. [Sole trader obligations](sole-trader-obligations.md) and [worldwide obligations](worldwide-obligations.md) require refresh, not automatic adoption. Operator confirms sole trader then proposed SCIO; Press not launched. Verify contracts, entities, locations, user counts and registration privately; do not publish private particulars.

## Identity and parties

[GOV.UK sole trader](https://www.gov.uk/become-sole-trader): individual is contractual obligor and generally personally liable. [E-commerce Regulations reg 6](https://www.legislation.gov.uk/uksi/2002/2[GOV.UK sole trade [CCR Sch 2](https://www.legislation.gov.uk/uksi/2013/3134/schedule/2), UK GDPR arts 13–14 require appropriate identity/contact disclosures. Resolve existing placeholders before launch. [2005 Scottish charities Act s49](https://www.legislation.gov.uk/asp/2005/10/section/49) makes a SCIO a body corporate; [OSCR](https://www.oscr.org.uk/managing-a-charity/responsibilities-of-scios-and-other-legal-forms/scios-a-guide/1-what-is-a-scio/). No automatic sole-trader conversion; novation/transfer, liabilities, assets, controller change, registration and charitable eligibility in #1265. Charity/free service not IPA exemptions.

[CRA s2](https://www.legislation.gov.uk/ukpga/2015/15/section/2): identify actual purchaser, agency and purpose rather than equate organisation account with individual consumer or all free users with no rights. Distinguish contracting member, mailbox user, correspondent, visitor, Press purchaser. Operational separation does not itself create separate liability.

## IPA decision tree

[IPA s261(10)–(13)](https://www.legislation.gov.uk/ukpga/2016/25/section/261): UK nexus through offering/providing telecom service to UK persons, controlling/providing system in or controlled from UK, or overseas system used by another to provide service to UK persons. Services include access/facilities and creation, management or storage of communications capable of transmission. [Notices Code June 2025 paras 2.1–2.6](https://www.gov.uk/government/publications/notices-regime-code-of-practice/notices-regime-code-of-practice-accessible) includes internet email/cloud; website providers only insofar as supplying telecom service. Code evidential status para 1.3, not superior to statute. Then identify specific instrument, recipient, jurisdiction and duty; proposed operators also covered by s253.

| Activity | Provisional classification |
|---|---|
| SMTP/IMAP and custom-domain mail | High confidence IPA operator; encryption does not change role. |
| Member web/Gemini | Likely IPA; storage/publication/access; own editorial site alone not automatically operator. |
| Private Git and drafts | Likely IPA cloud-style storage/access; GPG no exemption. |
| Managed VPS | Fact-dependent control/service; customer and supplier may coexist as operators. |
| DNS/registrars | Assess functions and control individually. |
| Press editorial/physical sales | Not ordinarily telecom/postal operator solely by publishing or dispatching own goods (s262(7), Code 2.8–2.9); online features separately assessed. |
| Host/subcontractor | May independently satisfy s261(10)(b); GDPR roles distinct. |

Do not confuse IPA with [Communications Act 2003 ss32–32A](https://www.legislation.gov.uk/ukpga/2003/21/section/32) narrower electronic communications definition (internet access, number-based interpersonal services, principal signal conveyance). Ordinary mail/hosting not obviously within that narrower test; confirm Ofcom general conditions/PECR classification if material.

## Small operator provisions

- [SI 2018/353 reg4(1),(3)](https://www.legislation.gov.uk/uksi/2018/353/made): Part 1 Sch 1 and Sch 3 (standing interception/equipment interference capabilities) cannot be imposed on operator neither providing nor intending to provide telecom services to more than 10,000 persons. Sch 2 communications-data capability not excluded. Individual warrant assistance remains possible; Code 7.3.
- [SI 2025/656 reg3(4)(a)](https://www.legislation.gov.uk/uksi/2025/656/made): changes by operator neither providing nor intending to provide telecom/postal service to more than 10,000 persons are not relevant changes for notification notices. [IPA s258A(12)](https://www.legislation.gov.uk/ukpga/2016/25/section/258A) also concerns prior/current assistance. Code 14.1–14.8; notification is not consent. No exemption from other notices. 2025 changes in force 20 June 2025; recheck amendments.
- [IPA s87](https://www.legislation.gov.uk/ukpga/2016/25/section/87): relevant communications-data retention up to 12 months under statutory conditions; no general small operator exclusion identified. Not a power under this section to retain message content.
- [IPA s253](https://www.legislation.gov.uk/ukpga/2016/25/section/253), [s255](https://www.legislation.gov.uk/ukpga/2016/25/section/255): applicable obligations, necessity/proportionality, judicial approval, feasibility/cost and consultation. Full powers matrix #1253.

Enacted wording includes exactly 10,000, unlike shorthand “fewer than” in Code 7.3/14.5. Both present provision and intention matter. No authoritative counting method found for shared accounts, group seats, service overlap, non-UK persons, public visitors and correspondents. Do not equate paid accounts with persons. Privately document aggregate estimate and business intentions; no new tracking solely to count. Counsel must confirm method before relying on exemption. Reassess growth/features. No artificial segmentation to claim exemption.

## Online Safety Act and intermediary liability

[OSA ss3–4](https://www.legislation.gov.uk/ukpga/2023/50/section/3) user-to-user/search and UK nexus; [Sch1 para1](https://www.legislation.gov.uk/ukpga/2023/50/schedule/1) email-only exemption and s3(5) related email treatment. [s226(12)](https://www.legislation.gov.uk/ukpga/2023/50/section/226) excludes access-facility provider from relevant control test; [s146(10)–(11)](https://www.legislation.gov.uk/ukpga/2023/50/section/146); [explanatory notes](https://www.legislation.gov.uk/ukpga/2023/50/notes/division/6/index.htm) give web hosting as example. Infrastructure can still face restriction orders and information duties.

Mail-only strong exemption; bundled hosting needs own assessment. Static sites under independent member control have strong infrastructure argument; if Kyriakon itself provides centrally controlled publishing where users encounter others' uploaded content, s3 may apply. Lack of comments not decisive. Managed publishing, sharing and shared Git need review (single-user repositories distinct). Press editorial/retail likely not user-to-user absent user features. Document boundaries and actual capabilities; if in scope assess risk, children access and duties before launch. Small size not blanket exemption. [Ofcom rules](https://www.ofcom.org.uk/online-safety/illegal-and-harmful-content/online-safety-rules-what-you-need-to-know). Do not carry categorical AUP exclusion forward without review.

[E-commerce regs 17–19,21](https://www.legislation.gov.uk/uksi/2002/2013/body): conditional intermediary protections; hosting reg19 turns on knowledge/awareness and expeditious action, not absolute immunity. Recheck SI 2026/407 and content notice handling in #1263; public content knowledge not permission to scan mail.

## Territorial scope

Scots choice is starting point, not exclusive universal forum. [Rome I art6](https://eur-lex.europa.eu/eli/reg/2008/593/oj/eng), [UK version](https://www.legislation.gov.uk/eur/2008/593/article/6): mandatory home consumer protections where trader pursues/directs activity to habitual residence and contract within activity. EU Brussels I Recast arts17–19 and UK jurisdiction rules separately. [Pammer/Hotel Alpenhof C-585/08 and C-144/09, EU:C:2010:740 paras69–93](https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX%3A62008CJ0585): accessibility alone insufficient; indicators of targeting matter. Not a decision of post-Brexit forum rules. Existing docs anticipate international sales; assess actual market scope; do not assume all countries covered or excluded. Tax/sanctions separately #1263.

UK GDPR arts3,4(7)–(8),28,44–49: processing in context of UK establishment covered regardless of server location; roles purpose-specific. Kyriakon controller for account/billing/security; potentially processor for organisation-controlled content/managed VPS. Hetzner likely processor for hosted data and independent controller for own purposes; Stripe roles per activity/agreement. Map actual contracts, subprocessors, locations, DNS, registrars, CAs, recipients and custodian. [EU GDPR arts3,27,48](https://eur-lex.europa.eu/eli/reg/2016/679/oj/eng/): EU establishment context or offering/monitoring Union individuals; representative unless exception (ongoing hosting unlikely occasional); Germany VPS alone not necessarily own establishment. [ICO transfer guidance](https://ico.org.uk/for-organisations/uk-gdpr-guidance-and-resources/international-transfers/receiving-personal-information-from-the-eea/). Check adequacy and transfer rules. Foreign orders require independent legal/transfer basis, not automatic compliance.

[EU DSA arts2–3,6,8–13,16,19](https://eur-lex.europa.eu/eli/reg/2022/2065/oj/eng): intermediary services offered with substantial EU connection, not mere accessibility. Hosting vs online platform distinct; small platform exemptions not blanket hosting exemption; contact/representative/notice-action duties may apply. Separate test from GDPR.

[EU e-evidence Regulation 2023/1543 arts1,3,4,34](https://eur-lex.europa.eu/eli/reg/2023/1543/oj/eng) applies 18 Aug 2026. [Directive 2023/1544 arts2–3](https://eur-lex.europa.eu/eli/dir/2023/1544/oj/eng) designated establishment/representative for covered services with substantial connection; deadline 18 Aug 2026 for providers offering on 18 Feb 2026, six months after starting for later entrants. Confirm national transposition and whether Kyriakon covered. Distinct from GDPR/DSA representation; orders can concern data regardless of storage location. Do not assume directive directly applicable. Foreign process/conflict safeguards #1253.

IPA s253(8) permits extraterritorial TCNs. [UK-US Data Access Agreement factsheet](https://www.gov.uk/government/publications/uk-us-data-access-agreement-factsheet/policy-factsheet-on-the-uk-us-data-access-agreement), [SI 2020/38](https://www.legislation.gov.uk/uksi/2020/38/made), [Crime (Overseas Production Orders) Act 2019](https://www.legislation.gov.uk/ukpga/2019/5/contents): qualifying cross-border orders/assistance, not unrestricted foreign disclosure. German provider separately subject to applicable German/EU powers. No immunity through overseas hosting.

## Counsel gates and handoff

1. Confirm counting method for SI 2018/353 reg4(3) and SI 2025/656 reg3(4), incl public visitors, foreign users, correspondents, group seats and service overlap. Ascertain actual intentions privately.
2. Confirm OSA s3/s226 boundary for static hosting, managed publishing, shared Git and bundled mail. Reassess new features.
3. Confirm contracting party, agency and consumer scope, Scots law/forum, controller/processor roles and actual DPAs.

4. If EU offered, confirm GDPR, DSA, e-evidence representatives and national implementation; review viable foreign market scope given data minimisation.
5. Confirm other communications/PECR rules and foreign supplier law, actual entities and access paths.
6. SCIO eligibility/transfer and continuity #1265; Press #1264.

Planning classification sufficient to proceed with conservative assumptions. Powers #1253, contracts #1255, data protection #1256, technical evidence #1257, withdrawal #1258, full legal docs #1263. No independent subagent available; official search excerpts and accessible June 2025 code inspected; some consolidated statute pages inaccessible, so reopen full official text and record amendment checks before legal sign-off. No change to user-facing terms or live infrastructure.
