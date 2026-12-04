use super::*;
use crate::mail::{keycheck::fixtures, pgp};
use std::io::Write;
use std::process::{Command, Stdio};

const ADDRESS: &str = "User.Name_1@Example.Net";
const UID: &str = "Chosen Name <User.Name_1@Example.Net>";
const OTHER_UID: &str = "Other Name <longer-user.name_1@example.net>";

struct Fixture {
    home: ScratchHome,
    fingerprint: String,
}

impl Fixture {
    fn new(age: u64, primary_expiry: &str, encryption_expiry: &str) -> Self {
        let home = ScratchHome::new().unwrap();
        let clock = format!("{age}!");
        gpg(
            &home,
            &[
                "--faked-system-time",
                &clock,
                "--quick-generate-key",
                UID,
                "ed25519",
                "cert",
                primary_expiry,
            ],
            &[],
        );
        let exported = gpg(&home, &["--armor", "--export"], &[]);
        let fingerprint = pgp::fingerprint(std::str::from_utf8(&exported).unwrap()).unwrap();
        gpg(
            &home,
            &[
                "--faked-system-time",
                &clock,
                "--quick-add-key",
                &fingerprint,
                "cv25519",
                "encr",
                encryption_expiry,
            ],
            &[],
        );
        Self { home, fingerprint }
    }

    fn action(&self, args: &[&str]) {
        gpg(&self.home, args, &[]);
    }

    fn public(&self) -> String {
        String::from_utf8(gpg(
            &self.home,
            &["--armor", "--export", &self.fingerprint],
            &[],
        ))
        .unwrap()
    }

    fn add_photo(&self) {
        // A one-pixel grayscale JPEG, sufficient for GnuPG's photo attribute.
        let photo = pgp::base64_decode(concat!(
            "/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAMCAgICAgMCAgIDAwMDBAYEBAQEBAgGBgUGCQgKCgkI",
            "CQkKDA8MCgsOCwkJDRENDg8QEBEQCgwSExIQEw8QEBD/wAALCAABAAEBAREA/8QAFAABAAAAAAAA",
            "AAAAAAAAAAAACf/EABQQAQAAAAAAAAAAAAAAAAAAAAD/2gAIAQEAAD8AVN//2Q==",
        ))
        .unwrap();
        let path = self.home.path().join("photo.jpg");
        std::fs::write(&path, photo).unwrap();
        gpg(
            &self.home,
            &["--command-fd", "0", "--edit-key", &self.fingerprint],
            format!("addphoto\n{}\nsave\n", path.display()).as_bytes(),
        );
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = Command::new("gpgconf")
            .arg("--homedir")
            .arg(self.home.path())
            .args(["--kill", "gpg-agent"])
            .output();
    }
}

fn gpg(home: &ScratchHome, args: &[&str], input: &[u8]) -> Vec<u8> {
    let mut child = Command::new("gpg")
        .args(["--no-options", "--homedir"])
        .arg(home.path())
        .args([
            "--batch",
            "--no-tty",
            "--pinentry-mode",
            "loopback",
            "--passphrase",
            "",
        ])
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("gpg is on PATH");
    child.stdin.take().unwrap().write_all(input).unwrap();
    let result = child.wait_with_output().unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    result.stdout
}

fn armor(binary: &[u8]) -> String {
    let body = pgp::base64_encode(binary);
    let wrap = body
        .as_bytes()
        .chunks(64)
        .map(|line| std::str::from_utf8(line).unwrap());
    let mut armor = format!("{}\n\n", pgp::BEGIN);
    for line in wrap {
        armor.push_str(line);
        armor.push('\n');
    }
    armor.push_str(pgp::END);
    armor.push('\n');
    armor
}

#[test]
fn retained_v4_refresh_evidence_uses_gnupgs_armor_checksum() {
    let uid = "current-uid@example.invalid";
    let evidence =
        refresh_evidence(include_str!("signature-expiry.asc"), &[uid.to_string()]).unwrap();
    let (_, bytes, _) = public_packets(&evidence).unwrap();
    let home = ScratchHome::new().unwrap();
    let armored = gpg(&home, &["--enarmor"], &bytes);
    let checksum = |armor: &str| {
        armor
            .lines()
            .find(|line| line.starts_with('='))
            .map(str::to_string)
    };
    assert_eq!(
        checksum(&evidence).expect("v4 refresh evidence carries a checksum"),
        checksum(std::str::from_utf8(&armored).unwrap()).unwrap()
    );
    let listing = gpg(
        &home,
        &["--with-colons", "--show-keys"],
        evidence.as_bytes(),
    );
    assert!(std::str::from_utf8(&listing).unwrap().contains(uid));
}

#[tokio::test]
async fn a_case_folded_exact_identity_exports_only_public_material_clients_can_encrypt_to() {
    let created = now_secs() - 5;
    let fixture = Fixture::new(created, "7d", "2d");
    fixture.action(&["--quick-add-uid", &fixture.fingerprint, OTHER_UID]);
    fixture.action(&[
        "--quick-add-uid",
        &fixture.fingerprint,
        "Tagged <User.Name_1+tag@example.net>",
    ]);
    fixture.add_photo();
    let public = fixture.public();
    let (_, _, input) = inspected_packets(&public).unwrap();
    assert!(input.iter().any(|packet| packet.tag == 17));
    let (binary, until) = wkd_certificate(
        "gpg",
        &public,
        &fixture.fingerprint,
        "user.name_1@example.NET",
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(until, Some(created + 2 * 24 * 60 * 60));
    let output = packets(&binary).unwrap();
    assert_eq!(single_fingerprint(&output).unwrap(), fixture.fingerprint);
    assert!(output
        .iter()
        .all(|packet| matches!(packet.tag, 2 | 6 | 13 | 14)));
    assert_eq!(
        output
            .iter()
            .filter(|packet| packet.tag == 13)
            .map(|packet| packet.body.as_slice())
            .collect::<Vec<_>>(),
        [UID.as_bytes()]
    );
    let recipient = ScratchHome::new().unwrap();
    gpg(&recipient, &["--no-autostart", "--import"], &binary);
    let encrypted = gpg(
        &recipient,
        &[
            "--no-autostart",
            "--trust-model",
            "always",
            "--recipient",
            ADDRESS,
            "--encrypt",
        ],
        b"disposable WKD test",
    );
    assert!(packets(&encrypted)
        .unwrap()
        .iter()
        .any(|packet| packet.tag == 1));
}

#[tokio::test]
async fn a_suffix_substring_fingerprint_mismatch_or_filter_expression_cannot_authorize() {
    let fixture = Fixture::new(now_secs() - 5, "0", "0");
    let public = fixture.public();
    for address in [
        "Name_1@example.net",
        "User.Name_1@example.ne",
        "User.Name_1+tag@example.net",
    ] {
        assert!(
            wkd_certificate("gpg", &public, &fixture.fingerprint, address)
                .await
                .unwrap()
                .is_none()
        );
    }
    assert!(wkd_certificate("gpg", &public, &"0".repeat(40), ADDRESS)
        .await
        .unwrap()
        .is_none());
    let address = "wrong@example.net || mbox = User.Name_1@example.net";
    let error = wkd_certificate("gpg", &public, &fixture.fingerprint, address)
        .await
        .unwrap_err();
    assert!(matches!(error, Error::WkdUnsupportedMailbox));
    assert!(!error.to_string().contains(address));
}

#[tokio::test]
async fn an_unsigned_identity_and_public_armor_with_secret_packets_are_refused() {
    let fixture = Fixture::new(now_secs() - 5, "0", "0");
    fixture.action(&["--quick-add-uid", &fixture.fingerprint, OTHER_UID]);
    let mut raw = gpg(&fixture.home, &["--export", &fixture.fingerprint], &[]);
    let index = raw
        .windows(ADDRESS.len())
        .position(|part| part == ADDRESS.as_bytes())
        .unwrap();
    raw[index] = b'X';
    assert!(wkd_certificate(
        "gpg",
        &armor(&raw),
        &fixture.fingerprint,
        "Xser.Name_1@Example.Net"
    )
    .await
    .unwrap()
    .is_none());
    let mut raw = gpg(&fixture.home, &["--export", &fixture.fingerprint], &[]);
    raw.extend(gpg(
        &fixture.home,
        &["--export-secret-keys", &fixture.fingerprint],
        &[],
    ));
    assert!(matches!(
        wkd_certificate("gpg", &armor(&raw), &fixture.fingerprint, ADDRESS).await,
        Err(Error::WkdUnexpectedInputPacket { tag: 5 })
    ));
    let mut separate = fixture.public().into_bytes();
    separate.extend(gpg(
        &fixture.home,
        &["--armor", "--export-secret-keys", &fixture.fingerprint],
        &[],
    ));
    assert!(matches!(
        wkd_certificate(
            "gpg",
            std::str::from_utf8(&separate).unwrap(),
            &fixture.fingerprint,
            ADDRESS,
        )
        .await,
        Err(Error::WkdPrivateKeyArmor)
    ));
}

#[tokio::test]
async fn revoking_the_recipient_uid_or_the_primary_prevents_publication() {
    let fixture = Fixture::new(now_secs() - 5, "0", "0");
    fixture.action(&["--quick-add-uid", &fixture.fingerprint, OTHER_UID]);
    fixture.action(&["--quick-revoke-uid", &fixture.fingerprint, UID]);
    let public = fixture.public();
    assert!(
        wkd_certificate("gpg", &public, &fixture.fingerprint, ADDRESS)
            .await
            .unwrap()
            .is_none()
    );
    let other = "longer-user.name_1@example.net";
    assert!(wkd_certificate("gpg", &public, &fixture.fingerprint, other)
        .await
        .unwrap()
        .is_some());

    let revocation_path = fixture
        .home
        .path()
        .join("openpgp-revocs.d")
        .join(format!("{}.rev", fixture.fingerprint));
    let revocation = std::fs::read_to_string(revocation_path).unwrap();
    let (_, revocation) = revocation.split_once(":-----BEGIN").unwrap();
    gpg(
        &fixture.home,
        &["--import"],
        format!("-----BEGIN{revocation}").as_bytes(),
    );
    assert!(
        wkd_certificate("gpg", &fixture.public(), &fixture.fingerprint, other)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn refresh_does_not_import_changed_bindings_or_revive_a_revoked_identity() {
    let fixture = Fixture::new(now_secs() - 60, "0", "1d");
    let authority = fixture.public();
    let expected_deadline = wkd_certificate("gpg", &authority, &fixture.fingerprint, ADDRESS)
        .await
        .unwrap()
        .unwrap()
        .1;
    assert!(expected_deadline.is_some());
    fixture.action(&["--quick-add-uid", &fixture.fingerprint, OTHER_UID]);
    fixture.action(&["--quick-set-expire", &fixture.fingerprint, "0", "*"]);
    let upload = fixture.public();
    let alias = "longer-user.name_1@example.net";
    let (answer, deadline) =
        refresh_certificate("gpg", &authority, &upload, &fixture.fingerprint, alias)
            .await
            .unwrap()
            .unwrap();
    assert_eq!(
        deadline, expected_deadline,
        "the uploaded binding cannot extend delivery's subkey"
    );
    let uids: Vec<_> = packets(&answer)
        .unwrap()
        .into_iter()
        .filter(|packet| packet.tag == 13)
        .map(|packet| packet.body)
        .collect();
    assert_eq!(uids, [OTHER_UID.as_bytes()]);

    fixture.action(&["--quick-revoke-uid", &fixture.fingerprint, UID]);
    assert!(refresh_certificate(
        "gpg",
        &fixture.public(),
        &upload,
        &fixture.fingerprint,
        ADDRESS
    )
    .await
    .unwrap()
    .is_none());
}

#[tokio::test]
async fn expired_and_signing_only_encryption_material_are_ineligible() {
    let expired = Fixture::new(1_600_000_000, "1d", "0");
    assert!(
        wkd_certificate("gpg", &expired.public(), &expired.fingerprint, ADDRESS)
            .await
            .unwrap()
            .is_none()
    );
    for (public, address) in [
        (fixtures::EXPIRED_SUBKEY, "expired@example.invalid"),
        (fixtures::NO_ENCRYPTION, "noenc@example.invalid"),
    ] {
        let fingerprint = pgp::fingerprint(public).unwrap();
        assert!(wkd_certificate("gpg", public, &fingerprint, address)
            .await
            .unwrap()
            .is_none());
    }
    let primary = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../keygen/fixtures/gpg-rsa-encryption-primary.asc"
    ));
    let fingerprint = pgp::fingerprint(primary).unwrap();
    assert_eq!(
        wkd_certificate("gpg", primary, &fingerprint, "rsaenc@example.invalid")
            .await
            .unwrap()
            .unwrap()
            .1,
        None
    );
}

#[test]
fn an_unrelated_identitys_expiry_does_not_cap_the_answer() {
    let now = now_secs();
    let fingerprint = "ABCDEF0123456789ABCDEF0123456789ABCDEF01";
    let row = |kind: &str, keyid: &str, expires: &str, uid: &str, class: &str, caps: &str| {
        format!(
            "{kind}:-:22:18:{keyid}:{}:{expires}:::{uid}:{class}:{caps}",
            now - 10
        )
    };
    let listing = [
        row("pub", fingerprint, "", "", "", "scESC"),
        format!("fpr:::::::::{fingerprint}"),
        row(
            "uid",
            fingerprint,
            &(now + 100).to_string(),
            "old@example.invalid",
            "13",
            "",
        ),
        row("uid", fingerprint, "", "alice@example.invalid", "13", ""),
        row(
            "sub",
            "0123456789ABCDEF0123456789ABCDEF01234567",
            "",
            "",
            "18",
            "e",
        ),
    ]
    .join("\n");
    assert_eq!(
        valid_until(
            &listing,
            fingerprint,
            None,
            Some("alice@example.invalid"),
            now
        )
        .unwrap(),
        Some(NEVER)
    );
    assert_eq!(
        valid_until(&listing, fingerprint, None, None, now).unwrap(),
        Some(now + 100),
        "without the address filter the unrelated expiry caps the answer"
    );
}

#[tokio::test]
async fn an_expired_certification_is_excluded_and_binding_expiry_limits_the_answer() {
    // Disposable GnuPG key created at 1600000000, then certified with signed
    // expiry subpackets on one UID (+86400s) and its encryption binding (+700000000s).
    let public = include_str!("signature-expiry.asc");
    let fingerprint = pgp::fingerprint(public).unwrap();
    assert!(
        wkd_certificate("gpg", public, &fingerprint, "expired-uid@example.invalid")
            .await
            .unwrap()
            .is_none()
    );
    let current = wkd_certificate("gpg", public, &fingerprint, "current-uid@example.invalid")
        .await
        .unwrap();
    assert_eq!(
        current.map(|(_, until)| until),
        (now_secs() < 2_300_000_000).then_some(Some(2_300_000_000))
    );
}
