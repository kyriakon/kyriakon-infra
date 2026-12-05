# Privacy notice

This notice explains what personal data we hold, why we hold it, how long we keep it and what you can ask us to do. It applies whether you pay for your account or use it without charge.

## Who is responsible for your data

kyriakon.net is run by Oliver Brotchie, a sole trader in the United Kingdom. He is the data controller for the data described here, which means he decides why it is held and what happens to it. The address at which the business is established is REPLACE_ME_TRADING_ADDRESS, and the contact address for any privacy question or request is admin@kyriakon.net. Our registration with the Information Commissioner's Office is REPLACE_ME_ICO_REFERENCE.

If you are in the European Union, our representative there is REPLACE_ME_REPRESENTATIVE, reached through REPLACE_ME_REPRESENTATIVE_CONTACT. The representative exists so that a Union member has somewhere in the Union to write about this notice.

If you are in Brazil, the encarregado under Article 41 of the LGPD is Oliver Brotchie, reached at admin@kyriakon.net.

This notice is one of the three documents you accept when you apply, alongside the terms of service and the acceptable use policy.

## What we hold, and why

Article 6 of the UK GDPR requires a lawful basis for each purpose, and the same article of the EU GDPR applies to a member in the Union. We rely on two bases, and on your contract rather than your consent.

| Purpose | What we hold | Lawful basis |
| --- | --- | --- |
| Reviewing your application | The username you request, your mail public key and your payment preference, plus any contact address, SSH public key or reason you give us | Performance of a contract, or steps at your request before one, Article 6(1)(b) |
| Running your account, delivering mail, hosting your site and repositories, and enforcing your storage allowance | Account data, public keys and storage usage | Contract, Article 6(1)(b) |
| Billing, renewal and receipts | The date you have paid through, your payment method and the payment ledger keyed by your token | Contract, Article 6(1)(b) |
| Abuse detection, outbound-mail spike watching, authentication-failure counting, rate limiting and blocklist checks | Log lines and aggregate counts | Legitimate interests, Article 6(1)(f), including the recognised interest in the security of network and information systems |
| Security logging that identifies you by address or timestamp | The raw per-user record | Legitimate interests, Article 6(1)(f). The seven-day window is what makes the balance defensible |
| Sorting the operator's mail and account applications | The message and application text the triage model reads, and the classifications and scores it produces | Contract, Article 6(1)(b). The model runs on the operator's own machine, separate from the mail server. It does not send text to a third-party service. |

We do not rely on consent. We rely on the contract to provide the service and on legitimate interests for security logging, so there is no consent to withdraw.

The triage model sorts messages and applications. A person decides whether to approve an application. The model does not make decisions with a legal or similarly significant effect, so Article 22 does not apply.

If you ask not to be charged, we record that the account is free, without recording why. Any reason you give does not survive the application window. We keep billing records for the period tax law requires, as shown below.

## What we do not hold

We collect no postal address at signup or at approval, and no legal name for an individual applicant. We hold no card details: card payment happens on Stripe's site and the card data never reaches us. We hold no country on your account. For a card payment the billing country in Stripe's record is the evidence we use where VAT or India's OIDAR rules need to know where a consumer is. Cash by post, cash in hand and Monero carry no country, so a prepaid payment supplies no country evidence; the signup form asks for none. We serve no third-party scripts, fonts or beacons on the pages we publish, and we use no analytics.

## What mail encryption protects

We encrypt message bodies, subjects and protected headers to your OpenPGP public key before they enter your mailbox. We do not hold your private key. If we are ordered to disclose the contents of your stored mail, we can provide only the encrypted messages.

That protection starts at the mailbox. Ordinary mail can be readable during delivery, and the separate mailbox that receives application keys is outside zero-access storage. Encryption does not prevent someone from changing the delivery software to read future mail. It does not protect a copy someone else has received.

Mail metadata includes the sender, recipient, timestamp and size. We can see it in the SMTP logs and the outer message wrapper. The seven-day limit applies to the raw logs.

## How long we keep things

| What | How long |
| --- | --- |
| Log records that identify you: smtpd envelope, Dovecot authentication, sshd, dns, the onboarding handler, and httpd access and error logs (capability URLs and request paths) | 7 days |
| Spam greylist and whitelist entries | about 36 days on the whitelist |
| Application data for an application that is rejected or abandoned, and the text the triage model saw | 90 days |
| An application draft you started but did not submit, with the answers given so far | 7 days after the last answer |
| Your account, mailbox, website, gemini capsule and git repositories | while the account exists, then deleted |
| The hold on your username, and the transition journal lines for your account | 90 days after deletion. A journal line written before the hold recorded the application token may remain |
| A suspended account | a 40-day grace, then deletion |
| An annual renewal that is not paid | no automatic lapse, grace or deletion. The operator follows up while the account remains |
| An account that lapses for non-payment | a 40-day grace, then deletion |
| Copies of deleted data in the encrypted backup repository | up to about 7 months after the data leaves the live tree |
| Billing and accounting records | 5 years after the 31 January filing deadline for the tax year, and 6 years once we are registered for VAT |
| Card data | never held by us; held by Stripe |

Deleting your account removes your live mailbox, website, Gemini capsule and Git repositories. Copies may remain in encrypted backups for up to about seven months, until the snapshots expire. We hold your username for 90 days before someone else can take it. We keep the transition journal lines for the same period. A journal line written before the hold recorded the application token may remain.

Tax law requires us to keep billing records longer. We record the amount, date and payment method against your payment token, rather than your username. When we delete the account, we also delete the link to the token. The remaining ledger entry no longer identifies you.

## Who else sees your data

Stripe processes card payments and holds the card data. Hetzner hosts the server and the backup repository, in Germany. Those are the only third parties in the path of your data, and neither is given your mail content. We do not sell data.

Mail you send is delivered to the recipient's mail server, which is outside our control, as is any copy the recipient keeps.

## Your rights

You have the right to see the data we hold about you, to have it corrected, to have it erased, to restrict or object to some processing, and to receive it in a portable form. The full set comes from Articles 15 to 21 of the UK GDPR.

To make a request, use the account page to export your data or to delete your account, or write to admin@kyriakon.net for anything else. We answer within one month of receiving the request, which is the deadline Article 12(3) sets. If a request is complex we may extend that by up to two further months, and we will tell you if we do. There is normally no charge. We may ask you to confirm control of the account before we act. For an ordinary account that confirmation is made from inside the account itself, not by sending us a document.

You also have the right to complain to us about how we handle your data, under section 164A of the Data Protection Act 2018, and the route to do that is below.

## If something goes wrong

If a breach of security puts your data at risk, we tell the Information Commissioner's Office within 72 hours of becoming aware of it, where the law requires it, and we tell you without undue delay if the risk to you is high. Those duties come from Articles 33 and 34 of the UK GDPR. If you are in Canada, we also tell the Office of the Privacy Commissioner of Canada where the breach creates a real risk of significant harm, which is the test in PIPEDA section 10.1. If you are in Switzerland, we also tell the Swiss Federal Data Protection and Information Commissioner where the breach is likely to put your personality or fundamental rights at high risk, which is the test in the FADP. A suspected breach can be reported to admin@kyriakon.net.

## Complaints

If you are unhappy with how we handle your data, tell us first at admin@kyriakon.net and we will try to put it right. You also have the right to complain to the Information Commissioner's Office at any time, and you do not have to come to us first. The ICO takes complaints at ico.org.uk/make-a-complaint and on 0303 123 1113.

If you are in Canada, you have the right to complain to the Office of the Privacy Commissioner of Canada at any time, and you do not have to come to us first. The Commissioner takes complaints at priv.gc.ca/en/report-a-concern. The same is true of the Swiss Federal Data Protection and Information Commissioner, which takes complaints at edoeb.admin.ch/en/submitting-a-complaint, Brazil's Autoridade Nacional de Proteção de Dados, which takes complaints at gov.br/anpd/pt-br/assuntos/denuncia-de-descumprimento-da-lgpd, and Japan's Personal Information Protection Commission, which takes complaints at ppc.go.jp/en/contactus. A complaint can also be made to India's Data Protection Board, which has no public portal.

This notice is in English, which section 5(3) of India's Digital Personal Data Protection Act permits. If you would rather use another language, tell us at admin@kyriakon.net and we will help.

## Changes to this notice

A material change, such as a change to what we hold or how long we keep it, gets at least thirty days' notice by email before it takes effect, with the difference published and the date it starts. If you object, you can cancel and we refund the unused part of your year. Changes that only fix wording take effect when published, with a changelog entry. The version you accepted when you applied is recorded by date and short commit.
