// The generator CLI writes fixture material only: an explicit `fixture`
// subcommand is required, and the secret export is owner-only.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("keygen-cli-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    dir
}

#[test]
fn a_bare_generation_is_a_usage_error_and_writes_nothing() {
    let out = temp_dir("bare");
    let result = Command::new(env!("CARGO_BIN_EXE_keygen"))
        .arg("ed25519")
        .arg(&out)
        .output()
        .expect("keygen starts");

    assert!(
        !result.status.success(),
        "the old member-style invocation must fail"
    );
    assert!(
        !out.exists(),
        "a refused invocation must not create the directory"
    );
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(stderr.contains("fixture"), "{stderr}");
}

#[test]
fn the_fixture_command_writes_an_owner_only_secret_without_printing_it() {
    let out = temp_dir("fixture");
    let result = Command::new(env!("CARGO_BIN_EXE_keygen"))
        .args(["fixture", "ed25519"])
        .arg(&out)
        .output()
        .expect("keygen starts");

    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let stdout = String::from_utf8_lossy(&result.stdout);
    assert!(
        !stdout.contains("PRIVATE KEY"),
        "the secret must not be printed: {stdout}"
    );

    let secret = fs::read_to_string(out.join("secret.asc")).expect("secret.asc written");
    assert!(secret.contains("PRIVATE KEY"));
    let public = fs::read_to_string(out.join("public.asc")).expect("public.asc written");
    assert!(public.contains("PUBLIC KEY"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(out.join("secret.asc"))
            .expect("secret metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "the secret export must be owner-only");
    }

    let _ = fs::remove_dir_all(&out);
}

#[test]
fn an_existing_secret_is_refused_and_left_intact() {
    let out = temp_dir("existing-secret");
    fs::create_dir_all(&out).expect("create fixture directory");
    let secret = out.join("secret.asc");
    fs::write(&secret, "sentinel").expect("seed the secret");

    let result = Command::new(env!("CARGO_BIN_EXE_keygen"))
        .args(["fixture", "ed25519"])
        .arg(&out)
        .output()
        .expect("keygen starts");

    assert!(
        !result.status.success(),
        "an occupied destination must fail"
    );
    assert_eq!(
        fs::read_to_string(&secret).expect("secret still readable"),
        "sentinel",
        "the existing secret must not be truncated"
    );
    assert!(
        !out.join("public.asc").exists(),
        "neither half may be written when the destination is occupied"
    );
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(stderr.contains("refusing to overwrite"), "{stderr}");

    let _ = fs::remove_dir_all(&out);
}

#[test]
fn an_existing_public_half_is_refused_and_left_intact() {
    let out = temp_dir("existing-public");
    fs::create_dir_all(&out).expect("create fixture directory");
    let public = out.join("public.asc");
    fs::write(&public, "sentinel").expect("seed the public half");

    let result = Command::new(env!("CARGO_BIN_EXE_keygen"))
        .args(["fixture", "ed25519"])
        .arg(&out)
        .output()
        .expect("keygen starts");

    assert!(
        !result.status.success(),
        "an occupied destination must fail"
    );
    assert_eq!(
        fs::read_to_string(&public).expect("public still readable"),
        "sentinel",
        "the existing public half must not be overwritten"
    );
    assert!(
        !out.join("secret.asc").exists(),
        "neither half may be written when the destination is occupied"
    );

    let _ = fs::remove_dir_all(&out);
}
