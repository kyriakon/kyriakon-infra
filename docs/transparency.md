# Transparency statement

This statement explains what Kyriakon can hand over when ordered to disclose data, and what the
hosting provider can hand over separately. You can check these claims against the published
configuration and the [threat model](threat-model.md).

## Stored member mail

Before messages enter your mailbox, we encrypt their bodies, subjects and protected headers to
your OpenPGP public key. We do not hold your private key. If we are ordered to hand over stored
member mail, we can provide the encrypted messages but cannot decrypt them.

Ordinary mail can still be readable during delivery. The separate `apply@` mailbox that receives
application keys is outside zero-access storage.

## What an operator can produce

Messages sent to the separate `apply@` mailbox while we still hold them.

Envelope metadata for mail the platform handled: sender, recipient, timestamp and size. Mail cannot
be routed without it, and it appears in SMTP logs and in the outer message wrapper.

Log records inside their retention window. `openbsd/etc/newsyslog.conf` bounds `maillog`, `authlog`
and `nsd.log` at seven days, so the raw per-user record expires about a week after it is written.
Records older than that do not exist to be produced. Abuse monitoring keeps aggregate counts rather
than per-address identifiers.

The account list: which accounts exist, their quota usage, and their published web and Gemini files,
which are public by design.

The DKIM signing key, which signs mail on egress, and the mail queue encryption key at
`/etc/mail/queue.key`.

## What an operator cannot produce

The contents of messages stored in a member's mailbox. Their private key is needed to read them.

Passwords you encrypted on your device before committing them to a `pass` repository. We can see
the encrypted files and Git metadata, including filenames and commit messages.

Anything already deleted under the retention rules, or anything that was never written because the
platform does not keep it: the log records past seven days, message text past the 90-day application
window, and per-address abuse data at all.

A user's private key or recovery phrase, neither of which has ever been submitted.

## What the infrastructure provider holds

The platform runs on a Hetzner virtual machine in Germany, with its backup repository on a Hetzner
storage box, also in Germany. The provider holds the disk image, the hypervisor, and the ability to
take a memory snapshot of the running machine. Those are the provider's to produce, on their own
legal process, and the platform cannot prevent it or detect it.

This is the reason for the named hypervisor ceiling in `threat-model.md`, and the reason the platform
plans an offline copy of the backup repository, on media the machine cannot reach, with a key it
never holds. That copy is decided (ADR 0007) and not yet made.

## Payments

Where a member pays by card, the processor holds the transaction and knows that a payment was made.
What it does not hold is a list of members: the payment lifecycle state lives on the platform's own
machine, so the processor is one of several ways to extend a date rather than the system of record.

Members paying by cash or by Monero are not in a processor's records at all. A posted payment is
matched by a token issued at approval, which carries no name or address, and a Monero payment is
matched by a per-member subaddress.

## What this statement does not cover

A compelled operator who modifies the delivery pipeline can capture mail in plaintext as it relays,
and can swap a public key to read future mail. A swap is detectable after the fact, in that the
user's client stops being able to decrypt, but it is not prevented.

Changing the delivery system or substituting a public key does not decrypt previously stored mail.
Someone who later obtains the original private key can read archived copies encrypted to that key.

Mail already delivered to a correspondent is outside our control.

Anything outside the platform's infrastructure, including the network path, the correspondent's
provider and the devices at either end, is outside this statement.

## Status

The mail stack, the backup and restore path, the control plane that holds payment state, and the
published configuration behind the claims in these documents is built and installed by the scripts
in `scripts/`. This statement describes what that system holds, not whether applications are open.
When a capability changes, this statement and `aup.md` are updated with it rather than before it.
