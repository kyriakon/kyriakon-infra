//! The record for a submitted key: its OpenPGP verdict and fingerprint, or the
//! shape of its OpenSSH upload key.
//!
//! The OpenPGP parsing, the three-condition verdict and the fingerprints are
//! [`super::pgp`]'s. This module keeps the two record shapes and the OpenSSH
//! shape check that decides whether sftp and git will accept an upload key.
//!
//! The verdict recorded is the shared crate's, not a value the client sends.
//! This module refuses only something that is not a public key block at all;
//! the form refuses an inspected key whose verdict is not "works", because
//! AEAD, an expiry, a revoked key or no encryption-capable key or subkey all stop delivery and
//! the applicant can still change the key. The parser-gap advisory proceeds.
//!
//! The fingerprints are hashes rather than checks: a number that names material
//! it was not computed from reads as a number that disagrees with the key on the
//! box. So [`super::pgp::fingerprint`] computes it over the material the
//! record carries, and [`super::pgp::public_key`] refuses a block carrying
//! more than one primary key (#918). The fingerprints decide nothing; the
//! signature check does.

use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use super::pgp;
use super::Error;
use crate::store::KeyRecord;

/// The box keyring entry a localpart's mail key is served from: one `<localpart>.asc`
/// per address, which is what the encrypting LMTP reads.
pub fn keyring_file(dir: &str, localpart: &str) -> PathBuf {
    Path::new(dir).join(format!("{localpart}.asc"))
}

/// The OpenSSH key types `scripts/provision-member.sh` writes into
/// `authorized_keys`. The script names the same list so the two can be read
/// against each other.
#[derive(Clone, Copy)]
enum Kind {
    Ed25519,
    Rsa,
    Ecdsa {
        name: &'static str,
        curve: &'static str,
        size: usize,
    },
    SkEd25519,
    SkEcdsa,
}

impl Kind {
    fn parse(text: &str) -> Option<Kind> {
        Some(match text {
            "ssh-ed25519" => Kind::Ed25519,
            "ssh-rsa" => Kind::Rsa,
            "ecdsa-sha2-nistp256" => Kind::Ecdsa {
                name: "ecdsa-sha2-nistp256",
                curve: "nistp256",
                size: 32,
            },
            "ecdsa-sha2-nistp384" => Kind::Ecdsa {
                name: "ecdsa-sha2-nistp384",
                curve: "nistp384",
                size: 48,
            },
            "ecdsa-sha2-nistp521" => Kind::Ecdsa {
                name: "ecdsa-sha2-nistp521",
                curve: "nistp521",
                size: 66,
            },
            "sk-ssh-ed25519@openssh.com" => Kind::SkEd25519,
            "sk-ecdsa-sha2-nistp256@openssh.com" => Kind::SkEcdsa,
            _ => return None,
        })
    }

    fn name(self) -> &'static str {
        match self {
            Kind::Ed25519 => "ssh-ed25519",
            Kind::Rsa => "ssh-rsa",
            Kind::Ecdsa { name, .. } => name,
            Kind::SkEd25519 => "sk-ssh-ed25519@openssh.com",
            Kind::SkEcdsa => "sk-ecdsa-sha2-nistp256@openssh.com",
        }
    }
}

/// A cursor over the length-prefixed fields of an OpenSSH key blob. Every read
/// is a `u32` big-endian length and that many bytes, refusing a length the blob
/// cannot hold.
struct Blob<'a> {
    raw: &'a [u8],
    at: usize,
}

impl<'a> Blob<'a> {
    fn string(&mut self) -> Option<&'a [u8]> {
        let start = self.at + 4;
        let len = u32::from_be_bytes(self.raw.get(self.at..start)?.try_into().ok()?) as usize;
        let end = start.checked_add(len)?;
        let field = self.raw.get(start..end)?;
        self.at = end;
        Some(field)
    }
}

/// An ssh `mpint`: non-empty, positive and minimally encoded, which is what
/// `sshbuf_get_bignum2` requires. RSA's exponent and modulus are the only two.
fn mpint(value: &[u8]) -> bool {
    match value {
        [] => false,
        [0, rest @ ..] => rest.first().is_some_and(|b| b & 0x80 != 0),
        [first, ..] => first & 0x80 == 0,
    }
}

/// An uncompressed ECDSA point: `0x04` and two coordinates of the curve's size.
fn point(value: &[u8], size: usize) -> bool {
    value.len() == 1 + 2 * size && value[0] == 0x04
}

/// Read the blob's fields for `kind`, and refuse anything left over.
fn wire_fields(kind: Kind, raw: &[u8]) -> bool {
    let mut blob = Blob { raw, at: 0 };
    if blob.string() != Some(kind.name().as_bytes()) {
        return false;
    }
    let fields_ok = match kind {
        Kind::Ed25519 => blob.string().is_some_and(|key| key.len() == 32),
        Kind::Rsa => blob.string().is_some_and(mpint) && blob.string().is_some_and(mpint),
        Kind::Ecdsa { curve, size, .. } => {
            blob.string() == Some(curve.as_bytes()) && blob.string().is_some_and(|q| point(q, size))
        }
        Kind::SkEd25519 => {
            blob.string().is_some_and(|key| key.len() == 32)
                && blob.string().is_some_and(|app| !app.is_empty())
        }
        Kind::SkEcdsa => {
            blob.string() == Some(b"nistp256".as_slice())
                && blob.string().is_some_and(|q| point(q, 32))
                && blob.string().is_some_and(|app| !app.is_empty())
        }
    };
    fields_ok && blob.at == raw.len()
}

/// Inspect an OpenSSH public key: the shape sftp and git will accept. A shape
/// check only; the mail check does not apply to an upload key.
///
/// The textual type names one of the forms `scripts/provision-member.sh` writes
/// into `authorized_keys`, and the base64 after it must be a whole key of that
/// type on the OpenSSH wire: every length-prefixed field present, the embedded
/// algorithm equal to the textual type, keys and points the right size, and no
/// trailing bytes. A truncated paste used to pass on the type alone, and the
/// approval was half applied: an account with no sftp and no git.
pub fn openssh_public_key(value: &str) -> Result<(), Error> {
    let value = value.trim();
    if value.is_empty() {
        return Err(Error::UploadKeyMissing);
    }
    let mut parts = value.split_whitespace();
    let text = parts.next().unwrap_or("");
    let kind = Kind::parse(text).ok_or(Error::NotOpenSshKey)?;
    let blob = parts.next().ok_or(Error::UploadKeyNoMaterial)?;
    let raw = pgp::base64_decode(blob).ok_or(Error::UploadKeyNotDecodable)?;
    if raw.is_empty() {
        return Err(Error::UploadKeyNoMaterial);
    }
    if !wire_fields(kind, &raw) {
        return Err(Error::UploadKeyMalformed { kind: kind.name() });
    }
    Ok(())
}

/// One submitted key block and what the check made of it. Splitting and
/// inspecting once is what lets a refused block, an advisory and a record share
/// one helper spawn.
#[derive(Debug)]
pub enum Inspected {
    /// An armoured public key block, inspected.
    Checked(pgp::Checked),
    /// Not an armoured public key block at all, which the form refuses.
    NotArmoured(Error),
}

impl Inspected {
    /// The refusal this block has earned, or `None` when it may deliver. The
    /// parser-gap advisory is not a refusal.
    pub fn refusal(&self) -> Option<String> {
        match self {
            Inspected::NotArmoured(source) => Some(source.to_string()),
            Inspected::Checked(checked) => checked.refusal().map(str::to_string),
        }
    }

    /// The inspection, when the block was a public key block at all.
    pub fn checked(&self) -> Option<&pgp::Checked> {
        match self {
            Inspected::Checked(checked) => Some(checked),
            Inspected::NotArmoured(_) => None,
        }
    }

    /// A block a caller could not frame at all. The count rule that refuses an
    /// answer uses one per block, so a front-end that sends one block to a peer
    /// still refuses an answer with none.
    pub fn not_armoured() -> Inspected {
        Inspected::NotArmoured(Error::NotArmoured)
    }
}

/// Split a key answer into its blocks and inspect each once. One helper spawn
/// per block, whatever the caller then does with the result.
pub fn inspect(value: &str) -> Vec<Inspected> {
    pgp::blocks(value)
        .iter()
        .map(|block| inspect_one(block))
        .collect()
}

/// Inspect one block: one helper spawn. A caller that has already split its
/// answer uses this for each block it selected.
pub fn inspect_one(block: &str) -> Inspected {
    match pgp::public_key(block) {
        Ok(checked) => Inspected::Checked(checked),
        Err(source) => Inspected::NotArmoured(source),
    }
}

/// Split and inspect only when the answer carries the number of blocks the
/// form expects. A count that disagrees is refused before any helper runs, and
/// every block is reported as unarmoured so the count sentence is the only
/// diagnostic the applicant sees.
pub fn inspect_expecting(value: &str, expected: Option<usize>) -> Vec<Inspected> {
    let blocks = pgp::blocks(value);
    if expected == Some(blocks.len()) {
        blocks.iter().map(|block| inspect_one(block)).collect()
    } else {
        (0..blocks.len())
            .map(|_| Inspected::not_armoured())
            .collect()
    }
}

/// Report a helper that could not answer, once per inspected block. The
/// advisory still proceeds; this only lets the operator tell a missing helper
/// apart from a parser gap. A front-end whose stderr is an applicant's terminal
/// must not call this.
pub fn report_helper_errors(blocks: &[Inspected]) {
    for block in blocks {
        if let Inspected::Checked(checked) = block {
            if let Some(error) = checked.helper_error() {
                crate::util::report(error, "keygen-check");
            }
        }
    }
}

/// How long one request's inspections may take in total. A helper has its own
/// ten-second deadline; a body of ten keys would otherwise hold the request for
/// a hundred seconds. What the budget leaves becomes the advisory, which ADR
/// 0008 lets file.
pub const INSPECTION_BUDGET: std::time::Duration = std::time::Duration::from_secs(8);

/// Inspect a key answer fully when it carries exactly `expected` blocks, and
/// not at all otherwise: the count rules refuse every other answer before an
/// entry is read, so a rejected answer starts no helper.
pub async fn inspect_async_expecting(value: &str, expected: Option<usize>) -> Vec<Inspected> {
    let blocks = pgp::blocks(value);
    if expected != Some(blocks.len()) {
        return blocks
            .into_iter()
            .map(|_| Inspected::not_armoured())
            .collect();
    }
    inspect_blocks_within(blocks.iter().map(String::as_str), INSPECTION_BUDGET).await
}

/// Inspect already-split blocks under one submission-wide `budget`, so the
/// number of blocks cannot multiply the helper's ten-second deadline. Past the
/// budget a block gets the advisory rather than another helper run; its local
/// structural check still runs first, so material that is not a key at all is
/// refused even then.
pub async fn inspect_blocks_within<'a>(
    blocks: impl IntoIterator<Item = &'a str>,
    budget: std::time::Duration,
) -> Vec<Inspected> {
    let deadline = tokio::time::Instant::now() + budget;
    let mut inspected = Vec::new();
    for block in blocks {
        inspected.push(inspect_one_within(block, deadline).await);
    }
    inspected
}

async fn inspect_one_within(block: &str, deadline: tokio::time::Instant) -> Inspected {
    // The local framing check runs once, inside `uninspected`, on the paths
    // that cannot ask the helper: a block that is not a key is a refusal even
    // when the budget is spent.
    let advisory = |block: &str| match pgp::uninspected(block) {
        Ok(checked) => Inspected::Checked(checked),
        Err(source) => Inspected::NotArmoured(source),
    };
    if tokio::time::Instant::now() >= deadline {
        return advisory(block);
    }
    match tokio::time::timeout_at(deadline, pgp::public_key_async(block)).await {
        Ok(Ok(checked)) => Inspected::Checked(checked),
        Ok(Err(source)) => Inspected::NotArmoured(source),
        // The budget, not the key: the advisory, never a refusal.
        Err(_) => advisory(block),
    }
}

/// The same answer when no helper may run: every block is the advisory, or a
/// placeholder when the count rule refuses it. A handler at its inspection
/// count uses this rather than queueing.
pub fn uninspected_expecting(value: &str, expected: Option<usize>) -> Vec<Inspected> {
    let blocks = pgp::blocks(value);
    if expected != Some(blocks.len()) {
        return blocks
            .into_iter()
            .map(|_| Inspected::not_armoured())
            .collect();
    }
    blocks
        .iter()
        .map(|block| match pgp::uninspected(block) {
            Ok(checked) => Inspected::Checked(checked),
            Err(source) => Inspected::NotArmoured(source),
        })
        .collect()
}

/// The record for one inspected mail key, with the fingerprint and verdict the
/// inspection carried rather than a second run of the check. The User ID
/// warnings are parsed from the same material in memory, so this spawns
/// nothing.
pub fn mail_key_from_checked(mailbox: String, address: &str, checked: &pgp::Checked) -> KeyRecord {
    let mut verdict = checked.verdict.clone();
    if !address.is_empty() {
        for warning in pgp::uid_warnings(&checked.material, address) {
            if verdict == "works" {
                verdict = warning;
            } else {
                verdict.push_str("; ");
                verdict.push_str(&warning);
            }
        }
    }
    KeyRecord {
        mailbox,
        fingerprint: checked.fingerprint.clone(),
        material: checked.material.trim().to_string(),
        verdict,
    }
}

/// The record for one mail key, inspecting the material once. A caller that
/// already holds a [`pgp::Checked`] uses [`mail_key_from_checked`] instead.
/// A block that does not parse is still recorded: the form refuses an inspected
/// finding, and the parser-gap advisory proceeds with the verdict saying what
/// the check found.
pub fn mail_key(mailbox: String, address: &str, material: &str) -> KeyRecord {
    match pgp::public_key(material) {
        Ok(checked) => mail_key_from_checked(mailbox, address, &checked),
        Err(_) => KeyRecord {
            mailbox,
            fingerprint: pgp::fingerprint(material).unwrap_or_default(),
            material: material.trim().to_string(),
            verdict: "unchecked".to_string(),
        },
    }
}

/// The record for one upload key. The mail check does not apply to it, so this
/// runs no helper: only the OpenSSH fingerprint is computed.
pub fn upload_key(material: &str) -> KeyRecord {
    KeyRecord {
        mailbox: String::new(),
        fingerprint: openssh_fingerprint(material).unwrap_or_default(),
        material: material.trim().to_string(),
        verdict: "unchecked".to_string(),
    }
}

/// The OpenSSH fingerprint `ssh-keygen -l` prints: `SHA256:` and the unpadded
/// base64 of the key blob's SHA-256. `None` when the line has no key material to
/// hash.
pub fn openssh_fingerprint(value: &str) -> Option<String> {
    let blob = value.split_whitespace().nth(1)?;
    let raw = pgp::base64_decode(blob)?;
    Some(format!(
        "SHA256:{}",
        pgp::base64_encode(&Sha256::digest(&raw))
    ))
}

/// The prototype's four key fixtures, shared by every test that needs a key of
/// a known shape: the keycheck tests below, the pgp tests, and the
/// form-validation tests in `flow`. The expired-subkey fixture is made by gpg
/// 2.5.24 with a faked 2020 clock and a one-day subkey; gpg's export includes it.
#[cfg(test)]
pub(crate) mod fixtures {
    // The core crate's manifest is `control/crates/core`, so three levels up
    // is the repository root. Naming it from there keeps the path readable and
    // independent of where this file sits.
    macro_rules! fixture {
        ($name:literal) => {
            include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../../keygen/fixtures/",
                $name
            ))
        };
    }
    pub(crate) const CLEAN: &str = fixture!("generated-clean.asc");
    pub(crate) const AEAD: &str = fixture!("gpg-aead.asc");
    pub(crate) const NO_ENCRYPTION: &str = fixture!("gpg-no-encryption-subkey.asc");
    pub(crate) const EXPIRED_SUBKEY: &str = fixture!("gpg-expired-subkey.asc");
    pub(crate) const PLATFORM_UID: &str = fixture!("platform-uid.asc");
}

#[cfg(test)]
mod tests {
    use super::fixtures::{CLEAN, PLATFORM_UID};
    use super::*;

    /// A spent budget keeps the advisory for valid material and still refuses
    /// a block that is not a key: the local structural check does not depend on
    /// the helper.
    #[tokio::test]
    async fn a_spent_budget_keeps_the_advisory_and_the_structural_refusal() {
        let inspected =
            inspect_blocks_within([fixtures::CLEAN, "not a key"], std::time::Duration::ZERO).await;
        assert_eq!(inspected.len(), 2);
        assert!(inspected[0].refusal().is_none());
        assert!(inspected[0]
            .checked()
            .and_then(pgp::Checked::advisory)
            .is_some());
        assert!(matches!(&inspected[1], Inspected::NotArmoured(_)));
    }

    /// The awaited path counts exactly as the sync one does: a matching answer
    /// is inspected, a mismatched one is placeholders with no spawn.
    #[tokio::test]
    async fn an_expecting_inspection_counts_before_it_spawns() {
        let inspected = inspect_async_expecting(CLEAN, Some(1)).await;
        assert_eq!(inspected.len(), 1);
        assert!(inspected[0].checked().is_some());
        let refused = inspect_async_expecting(CLEAN, Some(2)).await;
        assert_eq!(refused.len(), 1);
        assert!(matches!(&refused[0], Inspected::NotArmoured(_)));
    }

    /// The no-helper path is not a no-check path: a block the parser cannot
    /// read is still refused locally, and only a real certificate gets the
    /// advisory that files.
    #[test]
    fn an_uninspected_answer_still_validates_each_block_locally() {
        let valid = uninspected_expecting(CLEAN, Some(1));
        assert_eq!(valid.len(), 1);
        let checked = valid[0]
            .checked()
            .expect("a valid certificate gets the advisory");
        assert!(!checked.fingerprint.is_empty());
        assert!(valid[0].refusal().is_none());

        let truncated = &CLEAN[..CLEAN.len() / 2];
        let refused = uninspected_expecting(truncated, Some(1));
        assert_eq!(refused.len(), 1);
        assert!(
            matches!(&refused[0], Inspected::NotArmoured(_)),
            "{refused:?}"
        );
        assert!(refused[0].refusal().is_some());
    }

    #[test]
    fn a_uid_that_is_not_the_platform_address_is_a_warning_not_a_refusal() {
        assert!(pgp::uid_warnings(PLATFORM_UID, "alice@kyriakon.net").is_empty());
        let warnings = pgp::uid_warnings(CLEAN, "spike@kyriakon.net");
        assert!(
            warnings.iter().any(|w| w.contains("User ID")),
            "{warnings:?}"
        );
        let recorded = mail_key("spike".into(), "spike@kyriakon.net", CLEAN);
        assert!(recorded.verdict.contains("User ID"), "{}", recorded.verdict);
        // A person's key record has no mailbox; the username answer supplies
        // the expected address, so the review email still carries the warning.
        let person = mail_key(String::new(), "spike@kyriakon.net", CLEAN);
        assert!(person.verdict.contains("User ID"), "{}", person.verdict);
        assert!(!mail_key(String::new(), "alice@kyriakon.net", PLATFORM_UID)
            .verdict
            .contains("User ID"));
        // The rotation path passes no address and must not append a UID
        // warning to the verdict the rotation check reads.
        assert_eq!(mail_key(String::new(), "", CLEAN).verdict, "works");
    }

    /// A genuinely usable ed25519 key, the one `ssh-keygen -lf` names in the
    /// fingerprint test below.
    const ED25519: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEneyKlmR58gWNLesodiRodRAss6LnzTWOXQZDDTwgqE test@example";
    /// A 3072-bit RSA key, generated with `ssh-keygen -t rsa -b 3072`.
    const RSA: &str = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQDV3ouzQlpF4K8WdWc504cSKFP/84u27YX4/CGx51c+0zoadFYoI4xUspIh1I3WH795aIZv8/EsgG/yA1drrc3QQuK/nGfZNFPhfB+mkL2XSJIgR+tik7MW3RC/LIHs7gvV9WJMuLQr/43MbfqjP+v6qJHg4H7OxspNy4iTWOjzCBQ9T8DQ8CU+Bi48cJg9/+1h0AafcKp7+PUnXqMUEg2p2KCAZf7xznb0xvPUk9wG7sCwQhZwFL4a6ak2irLOpSDhX/JM273MN5GDnCpQ8KT9/ILpNHnFtuxP0zOoBlgJI+51vx41em2iblkMQ5syfsQ6X2J7B+eIAYr8K8NjkaL52ozFuflveUyi73tGfERCuofvHfLTW/6svxl/scIFtRXZwPpydTmzviuqRL2c3ZbVV8qHrPIOmBQhdJ8RUFyklqalOpyg3b9gKKrhHNWG1au2p0T3pRq9xd8D83LP/J/TbAU8kX99caofVROPChsUvDbJSnhBY7nq1GUF1D/Sv1k= test@example";
    /// A P-256 ECDSA key, generated with `ssh-keygen -t ecdsa -b 256`.
    const ECDSA: &str = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBBPaeuCROcG30bUS/0uW6sg7JLPDYx8X8YZnRZnWevBBRCepUvtdjcz+O8fYcvMFoIUqgXTcnAGeWYzrFf+W8+8= test@example";

    fn blob(line: &str) -> Vec<u8> {
        pgp::base64_decode(line.split_whitespace().nth(1).expect("a key blob"))
            .expect("the fixture decodes")
    }

    /// The blob's length-prefixed fields, which are what the key is made of.
    fn fields(raw: &[u8]) -> Vec<&[u8]> {
        let mut out = Vec::new();
        let mut at = 0;
        while at < raw.len() {
            let len = u32::from_be_bytes(raw[at..at + 4].try_into().unwrap()) as usize;
            at += 4;
            out.push(&raw[at..at + len]);
            at += len;
        }
        out
    }

    /// A wire blob from its length-prefixed fields, for the sk forms no
    /// software key can be generated for.
    fn wire(fields: &[&[u8]]) -> Vec<u8> {
        let mut raw = Vec::new();
        for field in fields {
            raw.extend_from_slice(&(field.len() as u32).to_be_bytes());
            raw.extend_from_slice(field);
        }
        raw
    }

    fn line(kind: &str, raw: &[u8]) -> String {
        format!("{kind} {} test@example", pgp::base64_encode(raw))
    }

    /// A usable sk-ed25519 line: the real ed25519 key bytes with an
    /// application, which is the extra field sshd reads for a resident key.
    fn sk_ed25519(application: &str) -> String {
        let key = blob(ED25519);
        let key = fields(&key)[1];
        line(
            "sk-ssh-ed25519@openssh.com",
            &wire(&[b"sk-ssh-ed25519@openssh.com", key, application.as_bytes()]),
        )
    }

    /// A usable sk-ecdsa line: the real P-256 point above, which is on the
    /// curve, in the resident key's framing.
    fn sk_ecdsa(q: &[u8], application: &str) -> String {
        line(
            "sk-ecdsa-sha2-nistp256@openssh.com",
            &wire(&[
                b"sk-ecdsa-sha2-nistp256@openssh.com",
                b"nistp256",
                q,
                application.as_bytes(),
            ]),
        )
    }

    #[test]
    fn an_openssh_key_is_checked_for_shape() {
        assert!(openssh_public_key(ED25519).is_ok());
        assert!(openssh_public_key(RSA).is_ok());
        assert!(openssh_public_key(ECDSA).is_ok());
        assert!(openssh_public_key("-----BEGIN PGP PUBLIC KEY BLOCK-----").is_err());
        assert!(openssh_public_key("ssh-ed25519 notbase64!!!").is_err());
    }

    /// The accepted types are the ones `scripts/provision-member.sh` writes into
    /// `authorized_keys`, and this list and that one are meant to be read against
    /// each other. The crate used to take any kind beginning `ssh-`, so a line the
    /// box refuses at provisioning time passed the form, and the approval was half
    /// applied: an account with no sftp and no git.
    #[test]
    fn the_upload_key_forms_are_the_ones_the_box_accepts() {
        let q = blob(ECDSA);
        let q = fields(&q)[2];
        for good in [
            ED25519.to_string(),
            RSA.to_string(),
            ECDSA.to_string(),
            sk_ed25519("ssh:test"),
            sk_ecdsa(q, "ssh:test"),
        ] {
            assert!(
                openssh_public_key(&good).is_ok(),
                "{good} should be accepted"
            );
        }
        for bad in [
            // A certificate line begins `ssh-` exactly as the first form does.
            "ssh-ed25519-cert-v01@openssh.com AAAAIHNzaC1lZDI1NTE5LWNlcnQAAA user@host",
            "ssh-dss AAAAB3NzaC1kc3MAAA user@host",
            "ecdsa-sha2-nistp256-cert-v01@openssh.com AAAAKGVjZHNhLXNoYTItbmlzdHAyNTYAAA user@host",
            "ecdsa-sha2-nistp256x AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAA user@host",
            // A resident key without the suffix the box wants.
            "sk-ssh-ed25519 AAAAGnNrLXNzaCAAA user@host",
        ] {
            assert!(openssh_public_key(bad).is_err(), "{bad} should be refused");
        }
    }

    /// A blob cut short still decodes, so the old type-only check recorded a
    /// fingerprint for a key sshd never accepts.
    #[test]
    fn a_truncated_upload_key_is_refused() {
        let raw = blob(ED25519);
        let cut = line("ssh-ed25519", &raw[..raw.len() - 1]);
        let error = openssh_public_key(&cut).expect_err("a truncated key");
        assert!(
            error.to_string().contains("ssh-ed25519"),
            "the refusal names the key type: {error}"
        );
    }

    /// The embedded algorithm is what sshd reads; the textual type is only the
    /// first word of the paste.
    #[test]
    fn an_upload_key_whose_algorithm_disagrees_is_refused() {
        let rsa_under_ed25519 = line("ssh-ed25519", &blob(RSA));
        assert!(openssh_public_key(&rsa_under_ed25519).is_err());
        let ed25519_under_rsa = line("ssh-rsa", &blob(ED25519));
        assert!(openssh_public_key(&ed25519_under_rsa).is_err());
    }

    /// Bytes after the last field are not part of the key sshd parses, and a
    /// field of the wrong size means the paste lost part of the line.
    #[test]
    fn trailing_bytes_and_wrong_sized_fields_are_refused() {
        let mut extra = blob(ED25519);
        extra.push(0);
        assert!(openssh_public_key(&line("ssh-ed25519", &extra)).is_err());

        let short = blob(ED25519);
        let key = fields(&short)[1];
        let short = wire(&[b"ssh-ed25519", &key[..31]]);
        assert!(openssh_public_key(&line("ssh-ed25519", &short)).is_err());

        let q = blob(ECDSA);
        let q = fields(&q)[2];
        let mismatched_curve = wire(&[b"ecdsa-sha2-nistp256", b"nistp384", q]);
        assert!(openssh_public_key(&line("ecdsa-sha2-nistp256", &mismatched_curve)).is_err());
    }

    #[test]
    fn an_ssh_fingerprint_is_the_one_ssh_keygen_prints() {
        let line = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEneyKlmR58gWNLesodiRodRAss6LnzTWOXQZDDTwgqE test@example";
        assert_eq!(
            openssh_fingerprint(line).as_deref(),
            Some("SHA256:AKJY00Q0wyarJib298vyVjNrGBFRYqsPeWcBluZNRQU"),
            "ssh-keygen -lf prints this for the same key"
        );
        assert_eq!(openssh_fingerprint("ssh-ed25519"), None);
    }
}
