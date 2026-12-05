# Refusals

This page explains what Kyriakon chooses not to build and what the service cannot do.

You can check our choices against the published configuration. The [threat model](threat-model.md) explains the limits that remain.

## What the platform will not build

We do not scan or classify message content on the mail server. Ordinary mail can still be
readable during delivery. The operator's own mail is sorted on a separate machine. To check the
mail path, see `openbsd/etc/smtpd.conf` and `openbsd/dovecot/dovecot.conf`.

Third-party inference for message content. No message text is sent to a hosted model. Check: no
inference endpoint in the mail path.

We do not hold a key that decrypts stored member mail. We cannot recover that mail for you if you
lose your private key and its backup. The delivery keyring at `/etc/kyriakon/keys/` holds only
public keys. You generate and keep the private key on your own device.

Retention of message or application text past the 90-day window. Check: the window in proposal
§5.9.1 and the retention section of `threat-model.md`.

We do not give standard accounts an interactive shell. `scripts/add-user.sh` creates the account
with `-s /sbin/nologin`.

A signup refused for a key it cannot inspect. The form refuses an inspected key that advertises
AEAD, expires, is revoked, or has no encryption-capable key or subkey, because delivery would fail after
provisioning; a well-framed block the parser cannot inspect proceeds with its warning, because a
parser gap is not proof the key is bad. Check: `flow::validate` and `flow::applicant::key_error`.

A warrant canary. It can be coerced into silence and it needs standing signing infrastructure, where
a static statement of capability in `transparency.md` is checkable against configuration. Check:
there is no canary to coerce.

Third-party analytics or scripts on the published sites. Check: the served files are static, with no
third-party script, font or beacon.

Read receipts, open tracking, or delivery telemetry beyond what SMTP requires. Check: nothing is
added to a message on egress.

A customer list held by a payment processor. Lifecycle state lives on the platform's own machine,
which makes a processor one of several ways to extend a date rather than the system of record.
Check: the payment state in the control plane, once it lands, with the processor holding no
member list.

## What the platform cannot do

A global passive adversary is not defended against. The platform's link and the correspondent's link
are both observable, and no amount of care at either end changes that.

We cannot protect a copy of mail a correspondent has already received. What they do with it is
outside our control.

Ciphertext archived today is not guaranteed to stay unreadable. Holding ciphertext and no key is a
claim about the present, and a key obtained later, or a broken KEM, reads history.

The strength of a client key cannot be verified. The platform sees the shape of a key and not what
produced it.

Verifiable boot integrity cannot be provided. On a virtual machine the firmware and the hypervisor
belong to somebody else, so there is no attestation chain a user could check.

Hardware trust below the management engine cannot be provided. No current x86 host provides it, and
this platform runs on commodity virtual hardware.

Mail already delivered cannot be erased. Deletion here does not reach a recipient's copy.

Availability under provider coercion cannot be guaranteed. The platform runs on a provider that can
be compelled, and the ceiling is stated in `threat-model.md`.

Suppression cannot be answered with cryptography. It is a jurisdiction and diversity problem, and the
defences are limited to raising its cost.

Physical coercion of the operator is out of scope, for the reading adversary and the suppression
adversary alike. It is listed here so that the omission is a decision.

## References

- The decisions behind these refusals are ADRs 0002, 0003, 0005, 0006, 0007 and 0008 in
  `../kyriakon/docs/decisions/`.
- `threat-model.md` states the limits these items are drawn from.
- `transparency.md` states what an operator can be made to produce.

## Why this list is the spine

Every claim elsewhere in these documents either rests on cryptography, and states its limit next to
it, or appears on one of these two lists. That is the standard the threat model sets for itself, and
it is the reason a reader can audit the platform without taking the operator's word for anything.
