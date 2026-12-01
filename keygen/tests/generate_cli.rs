// The generator CLI must never replace a key that is already on disk: the
// private half may be the only copy, and writing the two halves in sequence can
// otherwise leave a mismatched pair.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use pgp::composed::{Deserializable, SignedPublicKey, SignedSecretKey};
use pgp::types::KeyDetails;

fn run(dir: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_keygen"))
        .args(["fixture", "ed25519"])
        .arg(dir)
        .output()
        .expect("keygen runs")
}

fn fresh_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("keygen-cli-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    dir
}

#[test]
fn a_new_destination_writes_a_matching_pair() {
    let dir = fresh_dir("new");
    let output = run(&dir);
    assert!(output.status.success(), "{output:?}");

    let secret_raw = fs::read_to_string(dir.join("secret.asc")).expect("secret half is written");
    let public_raw = fs::read_to_string(dir.join("public.asc")).expect("public half is written");
    let (secret, _) =
        SignedSecretKey::from_armor_single(secret_raw.as_bytes()).expect("secret half parses");
    let (public, _) =
        SignedPublicKey::from_armor_single(public_raw.as_bytes()).expect("public half parses");
    assert_eq!(secret.fingerprint(), public.fingerprint());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn both_halves_existing_are_refused_and_preserved() {
    let dir = fresh_dir("both");
    fs::create_dir_all(&dir).unwrap();
    let secret = b"original secret bytes";
    let public = b"original public bytes";
    fs::write(dir.join("secret.asc"), secret).unwrap();
    fs::write(dir.join("public.asc"), public).unwrap();

    let output = run(&dir);

    assert!(!output.status.success(), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("refusing to overwrite"), "{stderr}");
    assert_eq!(fs::read(dir.join("secret.asc")).unwrap(), secret);
    assert_eq!(fs::read(dir.join("public.asc")).unwrap(), public);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn one_half_existing_is_refused_and_the_other_half_is_not_written() {
    for occupied in ["secret.asc", "public.asc"] {
        let dir = fresh_dir(occupied);
        fs::create_dir_all(&dir).unwrap();
        let original = b"original half bytes";
        fs::write(dir.join(occupied), original).unwrap();

        let output = run(&dir);

        assert!(!output.status.success(), "{occupied}: {output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("refusing to overwrite"),
            "{occupied}: {stderr}"
        );
        assert_eq!(fs::read(dir.join(occupied)).unwrap(), original);
        for half in ["secret.asc", "public.asc"] {
            if half != occupied {
                assert!(
                    !dir.join(half).exists(),
                    "{occupied}: {half} must not appear"
                );
            }
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
