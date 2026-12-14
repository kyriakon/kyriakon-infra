# Can ordinary mail clients detect conflicting key publication?

14 December 2026 · [Research question](https://github.com/kyriakon/kyriakon-infra/issues/1381) · [Reviewed source](https://github.com/kyriakon/kyriakon-infra/tree/cb2a0fd175ae20870790d6d5ea3e0494bec893b6)

**Recommendation for the release review.** Keep exact-address Web Key Directory (WKD) discovery, private operator monitoring and optional independent fingerprint checks. Obtain an explicit decision on deferring automatic key transparency. No reviewed stock workflow demonstrated that every sender checks a common key history. This is a source review. No production lookups or client tests were performed.

## What a sender can establish

| Mechanism | Evidence and limit |
| --- | --- |
| First contact | [Thunderbird](https://support.mozilla.org/en-US/kb/openpgp-thunderbird-howto-and-faq) requires an accepted key per recipient. A sender can compare its full primary fingerprint with the recipient’s own local key over an independently authenticated channel. Trust on first use accepts the risk of an initially substituted key. A second page on the same service cannot resolve that risk. |
| Subsequent contact | [Tuta](https://tuta.com/blog/key-verification) remembers a contact’s key and warns on unexpected changes. [GnuPG](https://www.gnupg.org/documentation/manuals/gnupg/GPG-Configuration-Options.html) normally searches locally before WKD. A cached key can bypass fresh discovery. Repeat verification on a fresh device unless trust state was securely transferred. |
| Different senders | [Proton](https://proton.me/support/key-transparency) documents a check in its web client against an auditable directory and periodic audits. A standard [WKD response](https://datatracker.ietf.org/doc/draft-koch-openpgp-webkey-service/) supplies an OpenPGP key without a comparable consistency proof. The [isolated rehearsal](https://github.com/kyriakon/kyriakon-infra/issues/1213#issuecomment-7445129490) demonstrated discovery and encryption. It did not compare conflicting views. |
| Operator monitoring | The [collector](https://github.com/kyriakon/kyriakon-infra/blob/cb2a0fd175ae20870790d6d5ea3e0494bec893b6/docs/runbook.md#L418) preserves observations of the delivery inventory away from the mail host. A dishonest host could report the expected inventory and serve another certificate only to one sender. An alert cannot establish which key a client actually used. |

## Privacy cost of a stronger directory

A public list indexed by plain hashes would let readers hash guessed addresses offline and compare. Even with unrelated user IDs filtered out, two successful WKD lookups returning the same public key share its [OpenPGP fingerprint](https://www.rfc-editor.org/rfc/rfc9580.html#section-5.5.4). Keep generated aliases unpublished by default. Warn before key reuse. Independent keys remove that particular link. Query timing, attached certificates and signatures can still correlate identities.

For a future pilot, evaluate an existing implementation of the IETF [architecture draft 13](https://datatracker.ietf.org/doc/html/draft-ietf-keytrans-architecture-13) and [protocol draft 06](https://datatracker.ietf.org/doc/html/draft-ietf-keytrans-protocol-06). These are drafts. A verifiable random function masks address and version labels. Commitments conceal values from the auditor. An auditor can still observe change timing and related removals. Anyone allowed to query guessed addresses can still learn from answers. Bound queries and avoid retaining contact lookup histories.

A verifier independent of the directory would need to check the exact address and key selected for encryption, proof freshness and consistency with earlier signed checkpoints. Detecting different histories requires exchanging checkpoints independently or checking an independent auditor’s signatures within a defined maximum delay. A compromised operator could still publish one globally consistent unauthorised change. Members must monitor their own bindings and have an independent way to challenge them.

This adds per-device state, ongoing proof checks, auditor availability, recovery after state loss and incident handling. Establish who operates the auditor, retention and erasure limits, and measured verification and storage costs before adoption. A standalone checker can help a willing sender. It cannot enforce a decision inside an unrelated mail client.

## Acceptance checks for disposable fixtures

1. Give two fresh senders different keys for the same address while leaving operator inventory unchanged. Record which client detects anything. Compare with independent fingerprint verification. In a pilot require evidence that conflicting histories are detected within the stated delay.
2. Test both [rotation paths](https://github.com/kyriakon/kyriakon-infra/blob/cb2a0fd175ae20870790d6d5ea3e0494bec893b6/docs/runbook.md#L540). A signature authorising a server change does not automatically prove continuity to a sender. Require explicit acceptance for a changed primary fingerprint and fresh independent verification to restore verified status. Treat lost-key recovery as a break in continuity.
3. Repeat with cached keys and a new device. Retire an alias and confirm fresh lookup stops. Never reissue a generated alias. For any reusable address test reassignment without inheriting trust. Record whether a cached key still permits sending.
4. Withhold or replay proofs. Display unavailable or stale status and stop any send requiring fresh proof. Never silently switch to plaintext. Test that two opted-in aliases using one key remain correlatable and that unpublished aliases expose no directory entry.
