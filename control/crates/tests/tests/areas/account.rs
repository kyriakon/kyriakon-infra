//! The account page's actions: each one files an intent the drain carries out,
//! and the drain owns every write an action finally makes. The handler's half is
//! in `src/responder/tests.rs`; these are the effects.

use crate::common::*;

/// One check's script stub: it logs its name and arguments, so a test sees the
/// call the transition made and in what order.
fn logging_script(fix: &Fix, name: &str) -> String {
    let log = fix.path("scripts.log");
    fix.script(
        name,
        &format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{log}.argv'\nprintf '%s %s\\n' '{name}' \"$*\" >> '{log}'\ncat >> '{log}.stdin'\n"
        ),
    );
    log
}

/// A real PGP public key block from the key-check fixtures, for a replacement:
/// the generator's own clean key, since a replacement must pass the same check
/// approval does.
fn replacement_key() -> String {
    let path = repo_root().join("keygen/fixtures/generated-clean.asc");
    std::fs::read_to_string(path).unwrap()
}

/// A fixture by file name, for a key whose verdict is the point of the test.
fn fixture(name: &str) -> String {
    std::fs::read_to_string(repo_root().join("keygen/fixtures").join(name)).unwrap()
}

/// A key with a `Control:` armour header, which the check ignores but this
/// test's helper reads to choose its answer. The fingerprint covers the key
/// packet, so the header changes no identity.
fn controlled_key(key: &str, control: &str) -> String {
    key.replacen(
        "-----BEGIN PGP PUBLIC KEY BLOCK-----\n",
        &format!("-----BEGIN PGP PUBLIC KEY BLOCK-----\nControl: {control}\n"),
        1,
    )
}

/// A helper whose answer a test chooses per key, beside the state file it reads.
/// The drain binary runs it as its own process, so its program path can differ
/// from the one the rest of the suite shares.
fn controlled_key_check(fix: &Fix) -> PathBuf {
    let state = fix.dir.join("keycheck-state");
    std::fs::create_dir_all(&state).unwrap();
    let real = kyriakon_control_core::mail::pgp::keygen_check_program();
    let state = state.to_str().unwrap();
    fix.script(
        "keygen-check-controlled",
        &format!(
            "#!/bin/sh\n\
             tmp=/tmp/keygen-check-$$.in\n\
             /bin/cat > \"$tmp\"\n\
             token=\n\
             while IFS= read -r line; do\n\
             \tcase \"$line\" in\n\
             \t\t\"Control: \"*) token=${{line#Control: }}; break;;\n\
             \tesac\n\
             done < \"$tmp\"\n\
             answer=\n\
             if [ -n \"$token\" ] && [ -f '{state}/'\"$token\" ]; then\n\
             \tIFS= read -r answer < '{state}/'\"$token\"\n\
             fi\n\
             case \"$answer\" in\n\
             \tadvisory-then-refuse:*)\n\
             \t\tif [ -f '{state}/'\"${{token}}.used\" ]; then\n\
             \t\t\tanswer=\"refuse:${{answer#advisory-then-refuse:}}\"\n\
             \t\telse\n\
             \t\t\t: > '{state}/'\"${{token}}.used\"\n\
             \t\t\tanswer=advisory\n\
             \t\tfi;;\n\
             esac\n\
             case \"$answer\" in\n\
             \tadvisory) echo uninspected; rm -f \"$tmp\"; exit 0;;\n\
             \tclean) echo ok; rm -f \"$tmp\"; exit 0;;\n\
             \trefuse:*) printf 'ok\\n%s\\n' \"${{answer#refuse:}}\"; rm -f \"$tmp\"; exit 0;;\n\
             esac\n\
             exec '{real}' \"$@\" < \"$tmp\"\n"
        ),
    );
    fix.keygen_check(&fix.path("bin/keygen-check-controlled"));
    state.into()
}

/// The helper's answer for one controlled key on the next run.
fn key_check_says(state: &std::path::Path, control: &str, answer: &str) {
    std::fs::write(state.join(control), format!("{answer}\n")).unwrap();
}

/// A throwaway signing keypair in a temporary GNUPGHOME, with its home, public
/// key, a detached armored signature over `payload`, and `payload` as a
/// clearsigned message. The private key never enters the repository, and the
/// homedir is removed with the temp directory.
fn signing_key(payload: &str) -> (std::path::PathBuf, String, String, String) {
    // A short path on purpose: gpg's agent socket lives under the homedir, and a
    // UNIX socket path is bounded, so the per-user temp directory's own long
    // path fails to connect the agent before key generation begins.
    let home = std::path::PathBuf::from("/tmp").join(format!("ks{}", ulid()));
    std::fs::create_dir_all(&home).unwrap();
    std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700)).unwrap();
    let uid = "kyriakon page <page@example.invalid>";
    let gpg = |args: &[&str]| {
        std::process::Command::new("gpg")
            .env("GNUPGHOME", &home)
            .args(args)
            .output()
            .expect("gpg is on PATH")
    };
    let gen = gpg(&[
        "--batch",
        "--no-tty",
        "--pinentry-mode",
        "loopback",
        "--passphrase",
        "",
        "--quick-generate-key",
        uid,
        "rsa2048",
        "sign",
        "0",
    ]);
    assert!(
        gen.status.success(),
        "keygen failed: {}",
        String::from_utf8_lossy(&gen.stderr)
    );
    let export = gpg(&["--batch", "--no-tty", "--armor", "--export", uid]);
    assert!(export.status.success(), "the key could not be exported");
    let public = String::from_utf8(export.stdout).unwrap();

    let signature = signing_key_with(&home, payload);
    let message = home.join("payload");
    let clear = gpg(&[
        "--batch",
        "--no-tty",
        "--pinentry-mode",
        "loopback",
        "--passphrase",
        "",
        "--output",
        home.join("payload.signed").to_str().unwrap(),
        "--clearsign",
        message.to_str().unwrap(),
    ]);
    assert!(
        clear.status.success(),
        "clearsigning failed: {}",
        String::from_utf8_lossy(&clear.stderr)
    );
    let clearsigned =
        std::fs::read_to_string(home.join("payload.signed")).expect("the clearsigned message");
    (home, public, signature, clearsigned)
}

/// A detached armored signature over `payload` by the key in `home`, so a test
/// can sign more than one payload with the same keypair.
fn signing_key_with(home: &std::path::Path, payload: &str) -> String {
    let message = home.join("payload");
    std::fs::write(&message, payload).unwrap();
    // gpg refuses to overwrite an existing output, and a second payload reuses
    // this homedir.
    let _ = std::fs::remove_file(home.join("payload.sig"));
    let sign = std::process::Command::new("gpg")
        .env("GNUPGHOME", home)
        .args([
            "--batch",
            "--no-tty",
            "--pinentry-mode",
            "loopback",
            "--passphrase",
            "",
            "--armor",
            "--output",
            home.join("payload.sig").to_str().unwrap(),
            "--detach-sign",
            message.to_str().unwrap(),
        ])
        .output()
        .expect("gpg is on PATH");
    assert!(
        sign.status.success(),
        "signing failed: {}",
        String::from_utf8_lossy(&sign.stderr)
    );
    std::fs::read_to_string(home.join("payload.sig")).expect("the signature file")
}

/// A password change files the plaintext and the drain hashes it, so the stored
/// hash is one the member typed. An intent carrying a handler-made hash is the
/// old shape and is refused before the script runs.
#[test]
fn a_password_change_hashes_the_plaintext_and_refuses_a_hash() {
    let fix = Fix::new("account-password");
    fix.page_account("alice", json!({}));
    let log = logging_script(&fix, "set-mail-password.sh");

    fix.file_page_action(
        "change-password",
        "alice",
        json!({"password": "a long new password"}),
    );
    let out = fix.drain();
    assert!(out.status.success(), "{}", body(&out));
    assert!(fix.intents().is_empty(), "the applied intent is removed");
    let written = std::fs::read_to_string(&log).unwrap();
    assert!(
        written.contains("set-mail-password.sh alice"),
        "the script did not see the account: {written}"
    );
    let stdin = std::fs::read_to_string(format!("{log}.stdin")).unwrap();
    let hash = stdin.trim();
    assert!(
        kyriakon_control_core::account::password::is_hash(hash),
        "{stdin}"
    );
    assert!(kyriakon_control_core::account::password::matches(
        "a long new password",
        hash
    ));
    let argv = std::fs::read_to_string(format!("{log}.argv")).unwrap();
    assert!(
        !argv.contains(hash) && !written.contains(hash),
        "the hash reached a process argument: {argv}"
    );
    assert!(argv.contains("alice"), "{argv}");
    assert!(!written.contains("a long new password"), "{written}");
    assert!(fix.journal().contains("\"outcome\":\"applied\""));

    // The old shape: a hash the handler chose, even a valid one, is refused.
    let chosen =
        kyriakon_control_core::account::password::make("a password the member never typed")
            .unwrap();
    fix.file_page_action("change-password", "alice", json!({"hash": chosen}));
    assert!(fix.drain().status.success());
    assert_eq!(
        std::fs::read_to_string(&log).unwrap(),
        written,
        "a handler-made hash reached usermod"
    );
    assert!(
        fix.journal()
            .contains("the intent carries a hash rather than a plaintext"),
        "{}",
        fix.journal()
    );
    assert!(fix.intents().is_empty(), "the refused intent is settled");
}

/// A password change from the page ends every session that was live before it:
/// the old cookie's record is what `lookup` reads, so deleting the record is
/// what stops a copied cookie opening the account. A login after the change is
/// a new record and works.
#[test]
fn a_password_change_revokes_the_live_page_session() {
    let fix = Fix::new("account-password-sessions");
    fix.page_account("alice", json!({}));
    logging_script(&fix, "set-mail-password.sh");
    let old = fix.open_session("alice");
    assert!(fix.session_is_live(&old));
    // Filed with the record this cookie belongs to. The helper's own login
    // would replace that record on the way to filing, and the assertion below
    // would then pass without `close_all` having run.
    fix.file_page_action_with_session(
        "change-password",
        "alice",
        Fix::session_id(&old),
        json!({"password": "a long new password"}),
    );

    let out = fix.drain();
    assert!(out.status.success(), "{}", body(&out));
    assert!(
        !fix.session_is_live(&old),
        "the cookie from before the change still opens the account"
    );
    assert!(
        fix.names("sessions")
            .iter()
            .all(|name| !name.ends_with(".json")),
        "a session record survived the change: {:?}",
        fix.names("sessions")
    );
    let fresh = fix.open_session("alice");
    assert!(
        fix.session_is_live(&fresh),
        "a login after the change was refused"
    );
}

/// An intent filed with a page session is refused after a later login replaced
/// that account's record. The record instance, not the username's id, is the
/// session the action was filed with, so a stolen cookie cannot ride a later
/// login through a pending intent.
#[test]
fn an_intent_filed_before_a_later_login_is_refused() {
    let fix = Fix::new("account-session-relogin");
    fix.page_account("alice", json!({}));
    let before = fix.read("accounts/alice/account.json");
    let old = fix.open_session("alice");
    let id = Fix::session_id(&old).to_string();

    // Back-date the record's creation and file the intent an hour later, so the
    // intent is the session's own. The fixture clock is the real one, so a
    // later login is the only thing that can make the record newer.
    let path = fix.dir.join("store/sessions").join(format!("{id}.json"));
    let now = time::OffsetDateTime::now_utc();
    let mut record: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    record["created_at"] = json!(kyriakon_control_core::util::stamp(
        now - time::Duration::hours(2)
    ));
    std::fs::write(&path, serde_json::to_vec_pretty(&record).unwrap()).unwrap();
    let filed_at = kyriakon_control_core::util::stamp(now - time::Duration::hours(1));
    fix.file_page_action_at(
        "outside-address",
        "alice",
        &id,
        &filed_at,
        json!({"address": "stolen@example.invalid"}),
    );

    // A second login writes the same path with a new record. The pending
    // intent names the old one.
    let _fresh = fix.open_session("alice");
    let out = fix.drain();
    assert!(out.status.success(), "{}", body(&out));
    assert!(
        fix.journal()
            .contains("the session was opened after the intent was filed"),
        "{}",
        fix.journal()
    );
    assert_eq!(
        fix.read("accounts/alice/account.json"),
        before,
        "the refused intent reached the account"
    );
    assert!(fix.intents().is_empty(), "the refused intent is settled");
}

/// The drain's pass clears a page session once its twelve hours have run out,
/// so the handler no longer has to walk the directory on a login.
#[test]
fn the_drain_clears_an_expired_page_session() {
    let fix = Fix::new("account-session-prune");
    let cookie = fix.open_session("alice");
    let id = Fix::session_id(&cookie).to_string();
    let path = fix.dir.join("store/sessions").join(format!("{id}.json"));
    let mut record: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    record["expires_at"] = json!("2020-01-01T00:00:00Z");
    std::fs::write(&path, serde_json::to_vec_pretty(&record).unwrap()).unwrap();

    let out = fix.drain();
    assert!(out.status.success(), "{}", body(&out));
    assert!(!path.exists(), "the pass left a spent session record");
}

/// One upload key serves sftp and git. Adding it writes the key the builder
/// reads and rebuilds the member; removing it takes both the store's copy and
/// the authorized_keys line away, and a key the account does not carry is
/// refused.
#[test]
fn an_upload_key_is_added_and_removed_for_both_sessions() {
    let fix = Fix::new("account-upload-key");
    fix.page_account("alice", json!({}));
    logging_script(&fix, "provision-member.sh");
    logging_script(&fix, "cron-apply.sh");
    logging_script(&fix, "remove-upload-key.sh");
    let fingerprint =
        kyriakon_control_core::mail::keycheck::openssh_fingerprint(UPLOAD_KEY).unwrap();

    fix.file_page_action(
        "upload-key",
        "alice",
        json!({"action": "add", "material": UPLOAD_KEY}),
    );
    assert!(fix.drain().status.success());
    assert_eq!(
        fix.read("keys/alice.pub").trim(),
        UPLOAD_KEY,
        "the key the builder reads is written"
    );
    assert!(fix.scripts_log().contains("provision-member.sh alice"));
    assert!(
        fix.scripts_log().contains("cron-apply.sh --web"),
        "the new vhosts are indexed and the daemons reloaded"
    );
    let account = fix.account("alice");
    assert_eq!(account["upload_keys"][0]["fingerprint"], json!(fingerprint));
    assert!(
        account["upload_keys"][0]["added_at"].is_string(),
        "the page shows the day the key was added: {account}"
    );
    assert!(
        fix.sent().contains("was added"),
        "the member is told the key changed: {}",
        fix.sent()
    );

    // A key that is not on the account is refused and nothing is removed.
    fix.file_page_action(
        "upload-key",
        "alice",
        json!({"action": "remove", "fingerprint": "SHA256:not-this-one"}),
    );
    assert!(fix.drain().status.success());
    assert!(
        !fix.read("keys/alice.pub").is_empty(),
        "the key is still there"
    );
    assert!(fix.journal().contains("\"outcome\":\"refused\""));
    assert!(
        !fix.sent().contains("was removed"),
        "a refused removal announced a change"
    );

    fix.file_page_action(
        "upload-key",
        "alice",
        json!({"action": "remove", "fingerprint": fingerprint}),
    );
    assert!(fix.drain().status.success());
    assert!(
        fix.read("keys/alice.pub").is_empty(),
        "the store's copy is gone"
    );
    assert!(fix.scripts_log().contains("remove-upload-key.sh alice"));
    assert!(
        fix.account("alice")
            .get("upload_keys")
            .is_none_or(Value::is_null),
        "the page no longer lists a key"
    );
    assert!(
        fix.sent().contains("was removed"),
        "the member is told the key was removed: {}",
        fix.sent()
    );
}

/// A removal whose notice cannot leave stays unapplied: the retry still finds
/// the key recorded, sends the one notice, and only then clears it. Sending
/// after the record update would silently lose the warning.
#[test]
fn an_upload_key_removal_waits_for_its_notice() {
    let fix = Fix::new("upload-key-notice-retry");
    fix.page_account("alice", json!({}));
    logging_script(&fix, "provision-member.sh");
    logging_script(&fix, "cron-apply.sh");
    logging_script(&fix, "remove-upload-key.sh");
    let fingerprint =
        kyriakon_control_core::mail::keycheck::openssh_fingerprint(UPLOAD_KEY).unwrap();
    fix.file_page_action(
        "upload-key",
        "alice",
        json!({"action": "add", "material": UPLOAD_KEY}),
    );
    assert!(fix.drain().status.success());

    fix.file_page_action(
        "upload-key",
        "alice",
        json!({"action": "remove", "fingerprint": fingerprint}),
    );
    fix.enqueuer_fails();
    // The pass reports the failure and keeps the intent for a later retry, so
    // it exits 0; what matters is that the record still names the key.
    assert!(fix.drain().status.success());
    assert_eq!(
        fix.account("alice")["upload_keys"][0]["fingerprint"],
        json!(fingerprint),
        "the record cleared before the notice left"
    );
    assert!(
        !fix.read("accounts/alice/notices.jsonl")
            .contains("was removed"),
        "a notice that never left was recorded"
    );
    assert_eq!(fix.intents().len(), 1, "the intent was not kept for retry");
    fix.enqueuer_works();
}

/// A lapsed or suspended account is not sending, so its upload session is not
/// rebuilt. Re-provisioning assigned the member class before the provisioner
/// saw the group the lapse emptied, which undid the lapse while the record
/// still said lapsed.
#[test]
fn an_upload_key_on_a_lapsed_account_is_refused() {
    let fix = Fix::new("account-upload-key-lapsed");
    fix.page_account("alice", json!({"state": "lapsed"}));
    logging_script(&fix, "provision-member.sh");

    fix.file_page_action(
        "upload-key",
        "alice",
        json!({"action": "add", "material": UPLOAD_KEY}),
    );
    assert!(fix.drain().status.success());
    assert!(fix.journal().contains("not sending"), "{}", fix.journal());
    assert!(
        !std::path::Path::new(&fix.path("keys/alice.pub")).exists(),
        "the key the builder reads was not written"
    );
    assert!(
        !fix.scripts_log().contains("provision-member.sh"),
        "the account's class was not rebuilt: {}",
        fix.scripts_log()
    );
    assert_eq!(fix.account("alice")["state"], json!("lapsed"));
}

/// The page session is a file the handler writes, so it cannot prove a name
/// outside the charset. Without the drain's own shape check, a forged session
/// naming `alice/../bob` reaches bob's record through the store's path join.
#[test]
fn a_forged_session_username_is_refused_and_writes_nothing() {
    let fix = Fix::new("account-forged-name");
    fix.page_account("bob", json!({}));
    let cookie = fix.open_session("alice");
    let id = Fix::session_id(&cookie).to_string();
    let path = fix.dir.join("store/sessions").join(format!("{id}.json"));
    let mut session: Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    session["username"] = json!("alice/../bob");
    std::fs::write(&path, serde_json::to_vec_pretty(&session).unwrap()).unwrap();

    let before = fix.read("accounts/bob/account.json");
    let intent = ulid();
    fix.write_intent(
        &intent,
        &json!({
            "id": intent,
            "kind": "outside-address",
            "filed_at": "2026-10-02T09:00:00Z",
            "username": "alice/../bob",
            "session": id,
            "address": "evil@example.invalid",
        }),
    );
    assert!(fix.drain().status.success());
    assert!(fix.intents().is_empty(), "the refused intent is settled");
    assert!(fix.journal().contains("\"outcome\":\"refused\""));
    assert_eq!(
        fix.read("accounts/bob/account.json"),
        before,
        "nothing reached the record the traversal names"
    );
}

/// The contact and recovery address is changed and cleared from the page, and
/// an address the form could not have accepted is refused by the drain too.
#[test]
fn the_contact_address_is_set_and_cleared_by_the_page() {
    let fix = Fix::new("account-address");
    fix.page_account("alice", json!({}));

    fix.file_page_action(
        "outside-address",
        "alice",
        json!({"address": "alice@example.invalid"}),
    );
    assert!(fix.drain().status.success());
    assert_eq!(
        fix.account("alice")["outside_address"],
        json!("alice@example.invalid")
    );

    fix.file_page_action(
        "outside-address",
        "alice",
        json!({"address": "not an address"}),
    );
    assert!(fix.drain().status.success());
    assert_eq!(
        fix.account("alice")["outside_address"],
        json!("alice@example.invalid"),
        "a refused address changes nothing"
    );

    fix.file_page_action("outside-address", "alice", json!({"address": ""}));
    assert!(fix.drain().status.success());
    assert!(
        fix.account("alice")
            .get("outside_address")
            .is_none_or(Value::is_null),
        "an empty field clears the address"
    );
}

/// Turning one lane off removes that lane's generated include and reloads once,
/// and leaves the other lane alone. Turning it back on regenerates it.
#[test]
fn turning_http_off_removes_only_the_web_include() {
    let fix = Fix::new("account-serving");
    fix.page_account(
        "alice",
        json!({"site_served": true, "capsule_served": true}),
    );
    logging_script(&fix, "provision-member-web.sh");
    logging_script(&fix, "provision-member-capsule.sh");
    logging_script(&fix, "cron-apply.sh");

    fix.file_page_action("serving", "alice", json!({"http": false, "gemini": true}));
    assert!(fix.drain().status.success());
    assert!(fix
        .scripts_log()
        .contains("provision-member-web.sh --remove alice"));
    assert!(
        !fix.scripts_log().contains("provision-member-capsule.sh"),
        "the lane that did not change is not touched: {}",
        fix.scripts_log()
    );
    assert!(fix.scripts_log().contains("cron-apply.sh --web"));
    let account = fix.account("alice");
    assert_eq!(account["site_served"], json!(false));
    assert_eq!(account["capsule_served"], json!(true));

    fix.file_page_action("serving", "alice", json!({"http": true, "gemini": true}));
    assert!(fix.drain().status.success());
    assert!(fix.scripts_log().contains("provision-member-web.sh alice"));
    assert_eq!(fix.account("alice")["site_served"], json!(true));
    assert_eq!(fix.account("alice")["capsule_served"], json!(true));
}

/// The record can say nothing about a lane while the lane serves, because
/// provision-member.sh wrote it. The save compares the effective value, so a
/// lane that is on and submitted on is not reprovisioned, and a lane already
/// recorded off and submitted off is not removed again.
#[test]
fn saving_a_serving_form_touches_no_lane_that_did_not_change() {
    let fix = Fix::new("account-serving-saved");
    fix.page_account(
        "alice",
        json!({
            "capsule_served": false,
            "upload_keys": [{"fingerprint": "SHA256:example", "added_at": "2026-10-02T09:00:00Z"}],
        }),
    );
    logging_script(&fix, "provision-member-web.sh");
    logging_script(&fix, "provision-member-capsule.sh");
    logging_script(&fix, "cron-apply.sh");

    fix.file_page_action("serving", "alice", json!({"http": true, "gemini": false}));
    assert!(fix.drain().status.success());
    assert!(
        !fix.scripts_log().contains("provision-member"),
        "no lane changed: {}",
        fix.scripts_log()
    );
    assert!(
        !fix.scripts_log().contains("cron-apply.sh"),
        "nothing changed, so there is nothing to reload: {}",
        fix.scripts_log()
    );
    let account = fix.account("alice");
    assert_eq!(account["site_served"], json!(true));
    assert_eq!(account["capsule_served"], json!(false));
}

/// Adding an upload key builds the member again, and provision-member.sh writes
/// both lanes. A lane the member turned off is removed again, so replacing a key
/// does not turn serving back on.
#[test]
fn adding_an_upload_key_keeps_a_lane_the_member_turned_off_off() {
    let fix = Fix::new("account-upload-key-serving");
    fix.page_account(
        "alice",
        json!({"site_served": false, "capsule_served": true}),
    );
    let log = logging_script(&fix, "provision-member.sh");
    fix.script(
        "provision-member-web.sh",
        &format!("#!/bin/sh\necho \"provision-member-web.sh $*\" >> '{log}'\n"),
    );
    fix.script(
        "provision-member-capsule.sh",
        &format!("#!/bin/sh\necho \"provision-member-capsule.sh $*\" >> '{log}'\n"),
    );
    fix.script(
        "cron-apply.sh",
        &format!("#!/bin/sh\necho \"cron-apply.sh $*\" >> '{log}'\n"),
    );

    fix.file_page_action(
        "upload-key",
        "alice",
        json!({"action": "add", "material": UPLOAD_KEY}),
    );
    assert!(fix.drain().status.success());
    let log = fix.scripts_log();
    assert!(log.contains("provision-member.sh alice"), "{log}");
    assert!(
        log.contains("provision-member-web.sh --remove alice"),
        "the lane the member turned off stays off: {log}"
    );
    assert!(
        !log.contains("provision-member-capsule.sh --remove"),
        "the lane that is on is left alone: {log}"
    );
    let provisioned = log.find("provision-member.sh alice").unwrap();
    let removed = log.find("provision-member-web.sh --remove alice").unwrap();
    let reloaded = log.find("cron-apply.sh --web").unwrap();
    assert!(
        provisioned < removed && removed < reloaded,
        "the removal comes after the rebuild and before the index pass: {log}"
    );
    let account = fix.account("alice");
    assert_eq!(account["site_served"], json!(false));
    assert_eq!(account["capsule_served"], json!(true));
}

/// A lane the record says nothing about is on once the account holds an upload
/// key, because provision-member.sh wrote it. Adding the first key records both
/// lanes on and removes neither, and a key already on the account with an
/// unrecorded lane leaves it on.
#[test]
fn an_unrecorded_lane_with_an_upload_key_is_on() {
    let fix = Fix::new("account-upload-key-unrecorded");
    fix.page_account("alice", json!({}));
    let log = logging_script(&fix, "provision-member.sh");
    for script in [
        "provision-member-web.sh",
        "provision-member-capsule.sh",
        "cron-apply.sh",
    ] {
        fix.script(
            script,
            &format!("#!/bin/sh\necho \"{script} $*\" >> '{log}'\n"),
        );
    }

    fix.file_page_action(
        "upload-key",
        "alice",
        json!({"action": "add", "material": UPLOAD_KEY}),
    );
    assert!(fix.drain().status.success());
    let log = fix.scripts_log();
    assert!(log.contains("provision-member.sh alice"), "{log}");
    assert!(!log.contains("--remove"), "no lane was recorded off: {log}");
    let account = fix.account("alice");
    assert_eq!(account["site_served"], json!(true), "{account}");
    assert_eq!(account["capsule_served"], json!(true), "{account}");

    // A second key finds an unrecorded lane that already serves: nothing is
    // removed, and the record keeps saying on.
    fix.amend_account("alice", |account| {
        account["site_served"] = Value::Null;
    });
    let before = fix.scripts_log().len();
    fix.file_page_action(
        "upload-key",
        "alice",
        json!({"action": "add", "material": UPLOAD_KEY}),
    );
    assert!(fix.drain().status.success());
    let log = &fix.scripts_log()[before..];
    assert!(
        !log.contains("--remove"),
        "the unrecorded lane stays on: {log}"
    );
    assert_eq!(
        fix.account("alice")["site_served"],
        json!(true),
        "{:?}",
        fix.account("alice")
    );
}

/// Stopping the yearly renewal sets `cancel_at_period_end` through the one API
/// write, and a prepaid or free account, which has no subscription, is refused.
#[test]
fn stopping_a_card_renewal_sets_the_flag_and_a_prepaid_account_is_refused() {
    let fix = Fix::new("account-renewal");
    fix.card_account("alice", Some("2027-10-02"));
    logging_script(&fix, "stripe-api.sh");
    fix.file_page_action("cancel-renewal", "alice", json!({}));
    assert!(fix.drain().status.success());
    assert!(
        fix.scripts_log()
            .contains("stripe-api.sh cancel sub_example"),
        "{}",
        fix.scripts_log()
    );
    assert_eq!(
        fix.account("alice")["payment"]["stripe"]["cancel_at_period_end"],
        json!(true)
    );
    assert_eq!(
        fix.account("alice")["payment"]["paid_until"],
        json!("2027-10-02"),
        "the paid period is not shortened"
    );

    let fix = Fix::new("account-renewal-prepaid");
    fix.page_account("alice", json!({}));
    logging_script(&fix, "stripe-api.sh");
    fix.file_page_action("cancel-renewal", "alice", json!({}));
    assert!(fix.drain().status.success());
    assert!(
        !fix.scripts_log().contains("stripe-api.sh"),
        "a prepaid account calls no processor"
    );
    assert!(fix.journal().contains("\"outcome\":\"refused\""));
}

/// A card-paying group's site owner stops the body's renewal from the account
/// page: the flag is written on the group, not on the mailbox, and another
/// mailbox in the body is refused.
#[test]
fn a_group_site_owner_stops_the_groups_renewal() {
    let fix = Fix::new("account-group-renewal");
    fix.file_group(
        "parish.example",
        "parish-secretary",
        &[("secretary", "parish-secretary")],
        &["parish-secretary"],
        None,
    );
    assert!(fix.drain().status.success());
    let path = fix.dir.join("store/groups/parish.example/group.json");
    let mut group: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    group["payment"]["rail"] = json!("card");
    group["payment"]["stripe"] = json!({
        "subscription": SUBSCRIPTION,
        "customer": "cus_example",
        "status": "active"
    });
    std::fs::write(&path, serde_json::to_vec_pretty(&group).unwrap()).unwrap();

    fix.file_page_action("cancel-renewal", "parish-secretary", json!({}));
    assert!(fix.drain().status.success());
    let log = fix.scripts_log();
    assert_eq!(
        log.matches("stripe-api.sh cancel sub_example").count(),
        1,
        "{log}"
    );
    let group: Value = serde_json::from_str(&fix.read("groups/parish.example/group.json")).unwrap();
    assert_eq!(
        group["payment"]["stripe"]["cancel_at_period_end"],
        json!(true),
        "{group}"
    );
    assert!(
        fix.account("parish-secretary")["payment"].is_null(),
        "the flag went on the mailbox"
    );

    // The body names another site owner: this mailbox may not stop its card.
    let mut group = group;
    group["site_owner"] = json!("parish-warden");
    group["payment"]["stripe"]["cancel_at_period_end"] = json!(false);
    std::fs::write(&path, serde_json::to_vec_pretty(&group).unwrap()).unwrap();
    fix.file_page_action("cancel-renewal", "parish-secretary", json!({}));
    assert!(fix.drain().status.success());
    assert!(
        fix.journal().contains("only the group's site owner"),
        "{}",
        fix.journal()
    );
    assert_eq!(
        fix.scripts_log()
            .matches("stripe-api.sh cancel sub_example")
            .count(),
        1,
        "a non-owner cancelled the group: {}",
        fix.scripts_log()
    );
}

/// A replacement not signed by the current key waits, warns every address the
/// account holds, can be cancelled, and applies when its window closes.
#[test]
fn a_mail_key_replacement_waits_out_its_window_and_can_be_cancelled() {
    let fix = Fix::new("account-rotation-pending");
    fix.page_account(
        "alice",
        json!({"mail_key": "AAAA", "outside_address": "alice@example.invalid"}),
    );
    let key = replacement_key();
    let fingerprint = kyriakon_control_core::mail::pgp::fingerprint(&key).unwrap();

    fix.file_page_action(
        "mail-key",
        "alice",
        json!({"action": "replace", "material": key, "signature": ""}),
    );
    assert!(fix.drain().status.success());
    let account = fix.account("alice");
    assert_eq!(account["rotation"]["fingerprint"], json!(fingerprint));
    assert_eq!(
        account["mail_key"],
        json!("AAAA"),
        "the key in use does not change before the window closes"
    );
    assert!(
        account["rotation"]["applies_at"].as_str().unwrap()
            > kyriakon_control_core::util::filed_at().as_str(),
        "the window is ahead: {account}"
    );
    let sent = fix.sent();
    assert!(
        sent.contains("alice@kyriakon.net") && sent.contains("alice@example.invalid"),
        "the warning goes to every address held: {sent}"
    );
    assert!(sent.contains("Confirm the replacement of your mail key"));

    // The page cancels it inside the window.
    fix.file_page_action("mail-key", "alice", json!({"action": "cancel"}));
    assert!(fix.drain().status.success());
    assert!(
        fix.account("alice")
            .get("rotation")
            .is_none_or(Value::is_null),
        "the pending replacement is cleared"
    );
    assert!(fix.sent().contains("was cancelled"));

    // A fresh request applies when its 72 hours end, on the next pass.
    fix.file_page_action(
        "mail-key",
        "alice",
        json!({"action": "replace", "material": key, "signature": ""}),
    );
    assert!(fix.drain().status.success());
    // A new request for the same key warns again: the record deduplicates on the
    // request, so only a retry of one request stays quiet.
    assert_eq!(
        fix.sent()
            .matches("Confirm the replacement of your mail key")
            .count(),
        4,
        "two requests, two addresses each: {}",
        fix.sent()
    );
    fix.amend_account("alice", |account| {
        account["rotation"]["applies_at"] = json!("2020-01-01T00:00:00Z");
    });
    assert!(fix.drain().status.success());
    let account = fix.account("alice");
    assert_eq!(account["mail_key"], json!(fingerprint));
    assert!(
        account.get("rotation").is_none_or(Value::is_null),
        "the window is spent"
    );
    assert_eq!(
        std::fs::read_to_string(fix.dir.join("keyring/alice.asc"))
            .unwrap()
            .trim(),
        key.trim(),
        "the keyring file delivery reads is the new key"
    );
}

/// One account's rotation that cannot be written is reported and left for the
/// retry; it does not stop another account's due rotation or the work queued
/// behind the sweep, and the retry does not mail the same failure every minute.
#[test]
fn a_failed_rotation_does_not_stop_the_sweep() {
    let fix = Fix::new("account-rotation-isolation");
    let failed = fixture("gpg-rsa-long.asc");
    let other = replacement_key();
    let failed_fingerprint = kyriakon_control_core::mail::pgp::fingerprint(&failed).unwrap();
    let other_fingerprint = kyriakon_control_core::mail::pgp::fingerprint(&other).unwrap();
    for (name, material) in [("alice", &failed), ("bob", &other)] {
        fix.page_account(name, json!({"mail_key": "AAAA"}));
        fix.file_page_action(
            "mail-key",
            name,
            json!({"action": "replace", "material": material, "signature": ""}),
        );
    }
    assert!(fix.drain().status.success());
    for name in ["alice", "bob"] {
        fix.amend_account(name, |account| {
            account["rotation"]["applies_at"] = json!("2020-01-01T00:00:00Z");
        });
    }
    // Only alice's keyring destination is unusable: the path the file goes to
    // is a directory. Bob's rotation and the spooled message behind the sweep
    // must still be done.
    std::fs::create_dir_all(fix.dir.join("keyring/alice.asc")).unwrap();
    fix.mail("unrelated", "victim@example.org", "no token here", "hello");

    let out = fix.drain();
    assert!(out.status.success(), "{}", body(&out));
    assert_eq!(
        fix.account("bob")["mail_key"],
        json!(other_fingerprint),
        "{}",
        fix.journal()
    );
    assert!(fix.account("bob")["rotation"].is_null());
    assert!(
        fix.names("mail/new").is_empty(),
        "the work behind the sweep did not run"
    );
    // The failed rotation is still pending and was not journalled as applied.
    assert_eq!(fix.account("alice")["mail_key"], json!("AAAA"));
    assert_eq!(
        fix.account("alice")["rotation"]["fingerprint"],
        json!(failed_fingerprint)
    );
    assert!(fix.journal().contains("account:alice"), "{}", fix.journal());
    assert_eq!(
        fix.sent().matches("the drain failed on").count(),
        1,
        "one alert for one failure: {}",
        fix.sent()
    );

    // A second pass, inside the backoff, retries the rotation and does not
    // repeat the alert.
    assert!(fix.drain().status.success());
    assert_eq!(
        fix.sent().matches("the drain failed on").count(),
        1,
        "the backoff repeated the alert: {}",
        fix.sent()
    );
    assert_eq!(
        fix.account("alice")["rotation"]["fingerprint"],
        json!(failed_fingerprint)
    );

    // Repair the destination: the next pass applies the pending rotation.
    std::fs::remove_dir_all(fix.dir.join("keyring/alice.asc")).unwrap();
    fix.age_failures();
    assert!(fix.drain().status.success());
    assert_eq!(fix.account("alice")["mail_key"], json!(failed_fingerprint));
    assert!(fix.account("alice")["rotation"].is_null());
    assert_eq!(
        std::fs::read_to_string(fix.dir.join("keyring/alice.asc"))
            .unwrap()
            .trim(),
        failed.trim()
    );
}

/// A replacement signed by the current key applies at once; one signed by a key
/// that is not the current one is refused and starts no window.
#[test]
fn a_mail_key_replacement_signed_by_the_current_key_applies_at_once() {
    let fix = Fix::new("account-rotation-signed");
    let key = replacement_key();
    let fingerprint = kyriakon_control_core::mail::pgp::fingerprint(&key).unwrap();

    let (_, public, signature, _) = signing_key(&fingerprint);
    let current = kyriakon_control_core::mail::pgp::fingerprint(&public).unwrap();
    fix.page_account("alice", json!({"mail_key": current}));
    fix.mail_key("alice", &public);

    fix.file_page_action(
        "mail-key",
        "alice",
        json!({"action": "replace", "material": key, "signature": signature}),
    );
    assert!(fix.drain().status.success());
    let account = fix.account("alice");
    assert_eq!(
        account["mail_key"],
        json!(fingerprint),
        "intents: {:?}\njournal: {}",
        fix.intents(),
        fix.journal()
    );
    assert!(
        account.get("rotation").is_none_or(Value::is_null),
        "a signed request skips the window: {account}"
    );
    assert_eq!(
        std::fs::read_to_string(fix.dir.join("keyring/alice.asc"))
            .unwrap()
            .trim(),
        key.trim()
    );
    // The operator hears about the rotation when it applies, so they publish
    // keys/<username>.asc before check-keyring-drift.sh's seven-day window ends.
    let sent = fix.sent();
    assert!(
        sent.contains("kyriakon: keyring: mail key rotated"),
        "{sent}"
    );
    assert!(
        sent.contains("alice") && sent.contains(&fingerprint),
        "the alert names the username and fingerprint: {sent}"
    );
    assert!(sent.contains("keys/alice.asc"), "{sent}");

    // A signature made with a different key is not the current key's, so
    // nothing changes.
    let fix = Fix::new("account-rotation-forged");
    let (_, public, _, _) = signing_key("another fingerprint");
    let current = kyriakon_control_core::mail::pgp::fingerprint(&public).unwrap();
    fix.page_account("alice", json!({"mail_key": current}));
    fix.mail_key("alice", &public);
    let (_, _, wrong, _) = signing_key("a different fingerprint");
    fix.file_page_action(
        "mail-key",
        "alice",
        json!({"action": "replace", "material": key, "signature": wrong}),
    );
    assert!(fix.drain().status.success());
    let account = fix.account("alice");
    assert_eq!(account["mail_key"], json!(current));
    assert!(
        account.get("rotation").is_none_or(Value::is_null),
        "a signature that does not verify starts no window: {account}"
    );
    assert!(fix.journal().contains("\"outcome\":\"refused\""));
}

fn keyring_fingerprint(path: &std::path::Path) -> Option<String> {
    kyriakon_control_core::mail::pgp::fingerprint(&std::fs::read_to_string(path).unwrap())
}

/// An account whose signed replacement is recorded and installed in the live
/// keyring, but whose account record still names the old key. The first pass
/// fails the keyring write and the second fails the account write, so the state
/// is the one a crash between the two leaves. Returns the intent id, the new
/// key and its fingerprint, the old fingerprint and the detached signature.
fn interrupted_signed_replacement(fix: &Fix) -> (String, String, String, String, String) {
    use std::os::unix::fs::PermissionsExt;

    let key = replacement_key();
    let new_fingerprint = kyriakon_control_core::mail::pgp::fingerprint(&key).unwrap();
    let (_, public, signature, _) = signing_key(&new_fingerprint);
    let old_fingerprint = kyriakon_control_core::mail::pgp::fingerprint(&public).unwrap();
    fix.page_account("alice", json!({"mail_key": old_fingerprint}));
    fix.mail_key("alice", &public);
    let id = fix.file_page_action(
        "mail-key",
        "alice",
        json!({"action": "replace", "material": key, "signature": signature}),
    );
    let keyring = fix.dir.join("keyring/alice.asc");

    // The authorization is recorded before the live file is replaced: fail the
    // keyring write and read the record the retry will rely on.
    let mode = std::fs::metadata(&keyring).unwrap().permissions().mode();
    std::fs::set_permissions(&keyring, std::fs::Permissions::from_mode(0o444)).unwrap();
    fix.drain();
    assert!(
        fix.journal().contains("\"outcome\":\"failed\""),
        "the keyring write did not fail: journal {}",
        fix.journal()
    );
    let account = fix.account("alice");
    assert_eq!(account["mail_key"], json!(old_fingerprint));
    assert_eq!(account["rotation"]["authorized"], json!(true));
    assert_eq!(account["rotation"]["request"], json!(id));
    assert_eq!(account["rotation"]["previous"], json!(old_fingerprint));
    assert_eq!(account["rotation"]["fingerprint"], json!(new_fingerprint));
    assert_eq!(
        keyring_fingerprint(&keyring).as_deref(),
        Some(old_fingerprint.as_str()),
        "the failed write left the live key"
    );
    std::fs::set_permissions(&keyring, std::fs::Permissions::from_mode(mode)).unwrap();
    fix.age_failures();

    // The live file is replaced, then the account commit fails.
    let tmp = fix.dir.join("store/accounts/alice/.account.json.tmp");
    std::os::unix::fs::symlink("/nonexistent", &tmp).unwrap();
    fix.drain();
    assert_eq!(
        keyring_fingerprint(&keyring).as_deref(),
        Some(new_fingerprint.as_str()),
        "the retry installed the replacement"
    );
    let account = fix.account("alice");
    assert_eq!(
        account["mail_key"],
        json!(old_fingerprint),
        "the account still names the old key: {account}"
    );
    let _ = std::fs::remove_file(&tmp);
    fix.age_failures();
    (id, key, new_fingerprint, old_fingerprint, signature)
}

/// A signed replacement interrupted after the keyring file changed but before
/// the account record did finishes on a retry of the same intent, and an
/// unrecognized live file is left alone rather than overwritten.
#[test]
fn an_interrupted_signed_replacement_finishes_with_its_recorded_identities() {
    let fix = Fix::new("account-rotation-interrupted");
    let (id, key, new_fingerprint, old_fingerprint, _) = interrupted_signed_replacement(&fix);
    let keyring = fix.dir.join("keyring/alice.asc");

    // A live file that is neither the old key nor the replacement is left as
    // it is; the record does not make any file the interrupted request.
    let unexpected = fixture("platform-uid.asc");
    let unexpected_fingerprint =
        kyriakon_control_core::mail::pgp::fingerprint(&unexpected).unwrap();
    assert_ne!(unexpected_fingerprint, old_fingerprint);
    assert_ne!(unexpected_fingerprint, new_fingerprint);
    std::fs::write(&keyring, &unexpected).unwrap();
    fix.drain();
    assert!(
        fix.journal().contains("left it alone"),
        "an unexpected live key was accepted: {}",
        fix.journal()
    );
    assert_eq!(std::fs::read_to_string(&keyring).unwrap(), unexpected);
    let account = fix.account("alice");
    assert_eq!(account["mail_key"], json!(old_fingerprint));
    assert_eq!(account["rotation"]["request"], json!(id));
    fix.age_failures();

    // With the intended file live, the same intent finishes exactly once.
    std::fs::write(&keyring, &key).unwrap();
    assert!(fix.drain().status.success(), "{}", fix.journal());
    let account = fix.account("alice");
    assert_eq!(account["mail_key"], json!(new_fingerprint), "{account}");
    assert!(
        account.get("rotation").is_none_or(Value::is_null),
        "the finished rotation is cleared: {account}"
    );
    assert_eq!(
        keyring_fingerprint(&keyring).as_deref(),
        Some(new_fingerprint.as_str())
    );
    assert!(fix.sent().contains("kyriakon: keyring: mail key rotated"));
}

/// A different request is not the recorded one, so it must not inherit the
/// signature check the record already passed.
#[test]
fn a_different_request_does_not_finish_an_interrupted_rotation() {
    let fix = Fix::new("account-rotation-other-request");
    let (id, key, _new_fingerprint, old_fingerprint, signature) =
        interrupted_signed_replacement(&fix);
    std::fs::remove_file(fix.dir.join("store/intents").join(format!("{id}.json"))).unwrap();

    fix.file_page_action(
        "mail-key",
        "alice",
        json!({"action": "replace", "material": key, "signature": signature}),
    );
    assert!(fix.drain().status.success());
    let account = fix.account("alice");
    assert_eq!(
        account["mail_key"],
        json!(old_fingerprint),
        "a different request finished the recorded rotation: {account}"
    );
    assert_eq!(account["rotation"]["request"], json!(id));
    assert!(fix.journal().contains("\"outcome\":\"refused\""));
}

/// An account record written before the `mail_key` field existed has no
/// fingerprint. The keyring entry is then the expected signer, so a signed
/// replacement still applies at once instead of waiting out the window.
#[test]
fn a_signed_replacement_reads_the_expected_key_from_the_keyring() {
    let fix = Fix::new("account-rotation-signed-no-record");
    let key = replacement_key();
    let fingerprint = kyriakon_control_core::mail::pgp::fingerprint(&key).unwrap();
    let (_, public, signature, _) = signing_key(&fingerprint);
    fix.page_account("alice", json!({"mail_key": null}));
    fix.mail_key("alice", &public);

    fix.file_page_action(
        "mail-key",
        "alice",
        json!({"action": "replace", "material": key, "signature": signature}),
    );
    assert!(fix.drain().status.success());
    let account = fix.account("alice");
    assert_eq!(
        account["mail_key"],
        json!(fingerprint),
        "intents: {:?}\njournal: {}",
        fix.intents(),
        fix.journal()
    );
    assert!(
        account.get("rotation").is_none_or(Value::is_null),
        "the keyring's fingerprint let the signature skip the window: {account}"
    );
}

/// A replacement carrying a verdict other than "works" is refused, so a key
/// that would stop delivery cannot enter the keyring from `/account`. The key
/// in use and the keyring file stay as they were. A block the parser could not
/// inspect carries an advisory, so it still starts a window.
#[test]
fn a_mail_key_replacement_refuses_an_expiring_or_aead_key() {
    let fix = Fix::new("account-rotation-refused");
    let clean = replacement_key();
    let current = kyriakon_control_core::mail::pgp::fingerprint(&clean).unwrap();
    fix.page_account("alice", json!({"mail_key": current}));
    fix.mail_key("alice", &clean);
    let before = std::fs::read_to_string(fix.dir.join("keyring/alice.asc")).unwrap();

    for (name, key, why) in [
        (
            "expiring",
            fixture("gpg-future-expiry.asc"),
            "The key expires",
        ),
        (
            "subkey expiring",
            fixture("gpg-future-expiry-subkey.asc"),
            "encryption subkey expires",
        ),
        ("AEAD", fixture("gpg-aead.asc"), "AEAD"),
    ] {
        fix.file_page_action(
            "mail-key",
            "alice",
            json!({"action": "replace", "material": key, "signature": "AAAA"}),
        );
        assert!(fix.drain().status.success());
        let account = fix.account("alice");
        assert_eq!(account["mail_key"], json!(current), "{name}: {account}");
        assert!(
            account.get("rotation").is_none_or(Value::is_null),
            "{name}: a refused key starts no window: {account}"
        );
        assert!(
            fix.journal().contains("\"outcome\":\"refused\"") && fix.journal().contains(why),
            "{name}: {}",
            fix.journal()
        );
        assert!(
            !fix.journal().contains("the signature does not verify"),
            "{name}: the verdict is checked before the signature: {}",
            fix.journal()
        );
    }

    // The parser cannot read this block, so the check is advisory and the
    // replacement proceeds rather than becoming impossible to start.
    let uninspected = GOOD_KEY;
    let fingerprint = kyriakon_control_core::mail::pgp::fingerprint(uninspected).unwrap();
    fix.file_page_action(
        "mail-key",
        "alice",
        json!({"action": "replace", "material": uninspected, "signature": ""}),
    );
    assert!(fix.drain().status.success());
    assert_eq!(
        fix.account("alice")["rotation"]["fingerprint"],
        json!(fingerprint),
        "{}",
        fix.journal()
    );

    assert_eq!(
        std::fs::read_to_string(fix.dir.join("keyring/alice.asc")).unwrap(),
        before,
        "the keyring file is unchanged"
    );
}

/// A replacement that was only advisory at request time can be definitively
/// refused when its window closes. The final verdict is then acted on: the
/// working key, its keyring bytes and the fingerprint stay as they were, and the
/// pending replacement is settled so the next pass does not inspect it again. A
/// clean final verdict still rotates.
#[test]
fn a_delayed_replacement_honours_a_refusal_when_its_window_ends() {
    let fix = Fix::new("account-rotation-refused-at-apply");
    let state = controlled_key_check(&fix);
    let current_key = replacement_key();
    let current = kyriakon_control_core::mail::pgp::fingerprint(&current_key).unwrap();
    fix.page_account("alice", json!({"mail_key": current}));
    fix.mail_key("alice", &current_key);
    let before = std::fs::read_to_string(fix.dir.join("keyring/alice.asc")).unwrap();

    let control = "delayed-refusal";
    let pending_key = controlled_key(&fixture("platform-uid.asc"), control);
    let pending = kyriakon_control_core::mail::pgp::fingerprint(&pending_key).unwrap();

    // The helper cannot answer when the request arrives, so the block is the
    // advisory and the replacement waits out its window.
    key_check_says(&state, control, "advisory");
    fix.file_page_action(
        "mail-key",
        "alice",
        json!({"action": "replace", "material": pending_key, "signature": ""}),
    );
    let out = fix.drain_binary();
    assert!(out.status.success(), "{}", body(&out));
    let account = fix.account("alice");
    assert_eq!(
        account["rotation"]["fingerprint"],
        json!(pending),
        "{}",
        fix.journal()
    );
    assert_eq!(account["mail_key"], json!(current));

    // The window closes and the helper now refuses the same material outright.
    fix.amend_account("alice", |account| {
        account["rotation"]["applies_at"] = json!("2020-01-01T00:00:00Z");
    });
    key_check_says(
        &state,
        control,
        "refuse:The key expires before the window ends",
    );
    let out = fix.drain_binary();
    assert!(out.status.success(), "{}", body(&out));
    let account = fix.account("alice");
    assert_eq!(
        account["mail_key"],
        json!(current),
        "the refusal leaves the fingerprint alone: {account}"
    );
    assert!(
        account.get("rotation").is_none_or(Value::is_null),
        "the refused replacement is settled: {account}"
    );
    assert_eq!(
        std::fs::read_to_string(fix.dir.join("keyring/alice.asc")).unwrap(),
        before,
        "the keyring bytes are the working key's"
    );
    assert!(
        fix.journal().contains("\"outcome\":\"refused\"")
            && fix
                .journal()
                .contains("The key expires before the window ends"),
        "{}",
        fix.journal()
    );
    assert!(
        fix.sent()
            .contains("Your mail key replacement was not applied"),
        "{}",
        fix.sent()
    );

    // The refusal is terminal: another pass neither inspects the key again nor
    // writes a second outcome.
    let settled = fix.journal();
    let out = fix.drain_binary();
    assert!(out.status.success(), "{}", body(&out));
    assert_eq!(
        fix.journal(),
        settled,
        "the refused replacement was retried"
    );

    // The same material is accepted when the final check is clean, so the new
    // verdict is what decided the refusal.
    key_check_says(&state, control, "advisory");
    fix.file_page_action(
        "mail-key",
        "alice",
        json!({"action": "replace", "material": pending_key, "signature": ""}),
    );
    let out = fix.drain_binary();
    assert!(out.status.success(), "{}", body(&out));
    fix.amend_account("alice", |account| {
        account["rotation"]["applies_at"] = json!("2020-01-01T00:00:00Z");
    });
    key_check_says(&state, control, "clean");
    let out = fix.drain_binary();
    assert!(out.status.success(), "{}", body(&out));
    let account = fix.account("alice");
    assert_eq!(account["mail_key"], json!(pending));
    assert!(
        account.get("rotation").is_none_or(Value::is_null),
        "a clean verdict still rotates: {account}"
    );
    assert_eq!(
        std::fs::read_to_string(fix.dir.join("keyring/alice.asc"))
            .unwrap()
            .trim(),
        pending_key.trim()
    );
}

/// The refusal notice is owed on the same record that clears the window, so a
/// failed enqueue leaves it for the next pass rather than losing it.
#[test]
fn a_refused_rotation_notice_is_retried_after_an_enqueue_failure() {
    let fix = Fix::new("account-rotation-refused-retry");
    let state = controlled_key_check(&fix);
    let current_key = replacement_key();
    let current = kyriakon_control_core::mail::pgp::fingerprint(&current_key).unwrap();
    fix.page_account("alice", json!({"mail_key": current}));
    fix.mail_key("alice", &current_key);

    let control = "delayed-refusal-retry";
    let pending_key = controlled_key(&fixture("platform-uid.asc"), control);
    key_check_says(&state, control, "advisory");
    fix.file_page_action(
        "mail-key",
        "alice",
        json!({"action": "replace", "material": pending_key, "signature": ""}),
    );
    assert!(fix.drain_binary().status.success());
    fix.amend_account("alice", |account| {
        account["rotation"]["applies_at"] = json!("2020-01-01T00:00:00Z");
    });
    key_check_says(
        &state,
        control,
        "refuse:The key expires before the window ends",
    );

    fix.enqueuer_fails();
    let out = fix.drain_binary();
    assert!(out.status.success(), "{}", body(&out));
    let account = fix.account("alice");
    assert_eq!(account["mail_key"], json!(current));
    assert!(
        account.get("rotation").is_none_or(Value::is_null),
        "the refused replacement is settled: {account}"
    );
    assert!(
        !fix.sent()
            .contains("Your mail key replacement was not applied"),
        "the failed enqueue lost the notice: {}",
        fix.sent()
    );

    fix.enqueuer_works();
    let out = fix.drain_binary();
    assert!(out.status.success(), "{}", body(&out));
    assert!(
        fix.sent()
            .contains("Your mail key replacement was not applied"),
        "the owed notice was not retried: {}",
        fix.sent()
    );
}

/// A signed request persists its rotation before applying it. When the final
/// check refuses that application, the pending record is cleared so no later
/// pass retries it, and the working key is untouched.
#[test]
fn an_immediate_signed_replacement_refused_at_apply_clears_its_record() {
    let fix = Fix::new("account-rotation-signed-refused-at-apply");
    let state = controlled_key_check(&fix);
    let control = "signed-apply-refusal";
    let pending_key = controlled_key(&fixture("platform-uid.asc"), control);
    let pending = kyriakon_control_core::mail::pgp::fingerprint(&pending_key).unwrap();
    let (_, public, signature, _) = signing_key(&pending);
    let current = kyriakon_control_core::mail::pgp::fingerprint(&public).unwrap();
    fix.page_account("alice", json!({"mail_key": current}));
    fix.mail_key("alice", &public);
    let before = std::fs::read_to_string(fix.dir.join("keyring/alice.asc")).unwrap();

    key_check_says(
        &state,
        control,
        "advisory-then-refuse:The key expires before the window ends",
    );
    fix.file_page_action(
        "mail-key",
        "alice",
        json!({"action": "replace", "material": pending_key, "signature": signature}),
    );
    let out = fix.drain_binary();
    assert!(out.status.success(), "{}", body(&out));
    let account = fix.account("alice");
    assert_eq!(
        account["mail_key"],
        json!(current),
        "the refusal leaves the fingerprint alone: {account}"
    );
    assert!(
        account.get("rotation").is_none_or(Value::is_null),
        "the persisted pending rotation is cleared: {account}"
    );
    assert_eq!(
        std::fs::read_to_string(fix.dir.join("keyring/alice.asc")).unwrap(),
        before,
        "the keyring bytes are the working key's"
    );
    assert!(
        fix.journal().contains("\"outcome\":\"refused\"")
            && fix
                .journal()
                .contains("The key expires before the window ends"),
        "{}",
        fix.journal()
    );
}

/// The page's test message goes to the account's own address, names the key
/// delivery uses, and is one a day: a second intent settled the same day sends
/// nothing, and an account with no recorded key has nothing to encrypt to.
#[test]
fn the_test_message_names_the_key_and_is_one_a_day() {
    let fix = Fix::new("account-test-mail");
    fix.page_account(
        "alice",
        json!({"mail_key": "SHA256:not-a-real-key-fingerprint"}),
    );

    // The day is later than the session and later than this pass's clock, so a
    // subject carrying it can only come from the intent. The handler stamps its
    // real filing time; the test names one it can assert.
    let day = kyriakon_control_core::util::date_after_days(1);
    let filed_at = format!("{day}T09:05:00Z");
    let file_test_mail = || {
        let cookie = fix.open_session("alice");
        fix.file_page_action_at(
            "test-mail",
            "alice",
            Fix::session_id(&cookie),
            &filed_at,
            json!({}),
        )
    };

    file_test_mail();
    let out = fix.drain();
    assert!(out.status.success(), "{}", body(&out));
    let sent = fix.sent();
    // The headers are the block before the first blank line. The body repeats
    // the subject as an example, so checking the whole message would pass on a
    // wrong outer header.
    let head = sent.split("\n\n").next().unwrap_or("");
    assert!(head.contains("To: alice@kyriakon.net"), "{sent}");
    assert!(
        head.contains("Subject: Your kyriakon.net test message ("),
        "the message's own subject header: {sent}"
    );
    assert!(
        head.contains(&format!("({day})")),
        "the subject's day is the intent's filing day, not this pass's clock: {sent}"
    );
    assert!(
        sent.contains("SHA256:not-a-real-key-fingerprint"),
        "the body names the key delivery used: {sent}"
    );
    assert!(
        sent.contains("Subject: ..."),
        "the body says what a client that drops the protected header shows: {sent}"
    );
    assert!(
        fix.read("accounts/alice/notices.jsonl")
            .contains("\"type\":\"test-mail\""),
        "the message is a notice like every other: {}",
        fix.read("accounts/alice/notices.jsonl")
    );
    assert!(fix.intents().is_empty(), "the applied intent is removed");

    // A second request the same day: the notice record refuses the message.
    file_test_mail();
    assert!(fix.drain().status.success());
    assert_eq!(fix.sent(), sent, "one message a day");
    assert!(
        fix.journal()
            .contains("a test message had already gone today"),
        "{}",
        fix.journal()
    );

    // An account with no recorded key has nothing to encrypt to.
    fix.amend_account("alice", |account| account["mail_key"] = Value::Null);
    file_test_mail();
    assert!(fix.drain().status.success());
    assert!(
        fix.journal().contains("no mail key recorded"),
        "{}",
        fix.journal()
    );
    assert_eq!(fix.sent(), sent, "nothing was sent");
}

/// The mail-key route: a detached signature or a clearsigned message over the
/// account's own platform address verifies against the keyring entry, prints the
/// signing key's fingerprint, and writes no request line.
#[test]
fn request_verify_accepts_the_keyring_key_over_the_accounts_own_address() {
    let fix = Fix::new("request-verify-key");
    let message = "From: Alice <alice@kyriakon.net>\nTo: admin@kyriakon.net\n\
                   Subject: my data\n\nPlease send me a copy.\n";
    let (_, public, detached, clearsigned) = signing_key(message);
    let fingerprint = kyriakon_control_core::mail::pgp::fingerprint(&public).unwrap();
    fix.page_account("alice", json!({}));
    fix.mail_key("alice", &public);

    let message_path = fix.path("message.eml");
    std::fs::write(&message_path, message).unwrap();
    let signature_path = fix.path("message.asc");
    std::fs::write(&signature_path, &detached).unwrap();
    let out = fix.ctl(&[
        "request",
        "verify",
        "--username",
        "alice",
        "--message",
        &message_path,
        "--signature",
        &signature_path,
    ]);
    assert!(out.status.success(), "{}", body(&out));
    assert!(
        String::from_utf8_lossy(&out.stdout).contains(&fingerprint),
        "the verified fingerprint is printed: {}",
        body(&out)
    );

    // The clearsigned form carries its own signature and needs no flag.
    let clearsigned_path = fix.path("message-signed.eml");
    std::fs::write(&clearsigned_path, &clearsigned).unwrap();
    let out = fix.ctl(&[
        "request",
        "verify",
        "--username",
        "alice",
        "--message",
        &clearsigned_path,
    ]);
    assert!(out.status.success(), "{}", body(&out));
    assert!(String::from_utf8_lossy(&out.stdout).contains(&fingerprint));
    // The operator records what was signed, so the command prints the text the
    // armour covers rather than describing it.
    let printed = body(&out);
    assert!(printed.contains("signed text:"), "{printed}");
    assert!(printed.contains("Please send me a copy."), "{printed}");

    // A group mailbox's own address is at the group's domain, not kyriakon.net.
    let group_message = "From: alice@example.org\n\nPlease send me a copy.\n";
    let (_, public, detached, _) = signing_key(group_message);
    fix.page_account("alice", json!({"group": "example.org"}));
    fix.mail_key("alice", &public);
    std::fs::write(&message_path, group_message).unwrap();
    std::fs::write(&signature_path, &detached).unwrap();
    let out = fix.ctl(&[
        "request",
        "verify",
        "--username",
        "alice",
        "--message",
        &message_path,
        "--signature",
        &signature_path,
    ]);
    assert!(out.status.success(), "{}", body(&out));

    assert!(
        !fix.dir.join("store/accounts/alice/requests.jsonl").exists(),
        "verification wrote a request line"
    );
}

/// The check refuses a missing keyring entry, a signature by another key, a
/// message from the outside contact address, and one from another domain.
#[test]
fn request_verify_refuses_a_wrong_signer_from_or_missing_keyring_entry() {
    let fix = Fix::new("request-verify-refusals");
    let own = "From: alice@kyriakon.net\n\nPlease send me a copy.\n";
    let (home, keyring, keyring_signature, _) = signing_key(own);
    fix.page_account("alice", json!({"outside_address": "alice@example.invalid"}));
    let message_path = fix.path("message.eml");
    std::fs::write(&message_path, own).unwrap();
    let signature_path = fix.path("signature.asc");
    std::fs::write(&signature_path, &keyring_signature).unwrap();

    let verify = [
        "request",
        "verify",
        "--username",
        "alice",
        "--message",
        &message_path,
        "--signature",
        &signature_path,
    ];
    let out = fix.ctl(&verify);
    assert!(!out.status.success());
    assert!(body(&out).contains("holds no key"), "{}", body(&out));

    fix.mail_key("alice", &keyring);

    // A signature made with another key over the same text.
    let (_, _, wrong_signature, _) = signing_key(own);
    std::fs::write(&signature_path, &wrong_signature).unwrap();
    let out = fix.ctl(&verify);
    assert!(!out.status.success());
    assert!(body(&out).contains("does not verify"), "{}", body(&out));

    // The account's outside contact address, correctly signed.
    let outside = "From: alice@example.invalid\n\nPlease send me a copy.\n";
    let outside_signature = signing_key_with(&home, outside);
    std::fs::write(&message_path, outside).unwrap();
    std::fs::write(&signature_path, &outside_signature).unwrap();
    let out = fix.ctl(&verify);
    assert!(!out.status.success());
    let refusal = body(&out);
    assert!(refusal.contains("outside contact address"), "{refusal}");
    assert!(refusal.contains("password route"), "{refusal}");

    // Another domain is not the account's own address even when signed.
    let other = "From: alice@other.example\n\nPlease send me a copy.\n";
    let other_signature = signing_key_with(&home, other);
    std::fs::write(&message_path, other).unwrap();
    std::fs::write(&signature_path, &other_signature).unwrap();
    let out = fix.ctl(&verify);
    assert!(!out.status.success());
    assert!(
        body(&out).contains("not the account's own address"),
        "{}",
        body(&out)
    );

    assert!(
        !fix.dir.join("store/accounts/alice/requests.jsonl").exists(),
        "a refused check wrote a request line"
    );
}

/// Unsigned request text above the clearsigned block is refused before gpg sees
/// the file: the armour would verify and the operator would record the text above
/// it as the member's request.
#[test]
fn request_verify_refuses_unsigned_text_before_the_armour() {
    let fix = Fix::new("request-verify-prefix");
    fix.page_account("alice", json!({}));
    // The keyring entry has to exist for the framing check to be reached; the
    // signed block below is never verified because the text above it is refused.
    fix.mail_key("alice", GOOD_KEY);
    let armour = "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n\
                  From: alice@kyriakon.net\n\nPlease send me a copy.\n\
                  -----BEGIN PGP SIGNATURE-----\n\nAAAA\n\
                  -----END PGP SIGNATURE-----\n";
    let message = format!(
        "From: alice@kyriakon.net\nSubject: my data\n\n\
         please delete my account and everything in it\n\n{armour}"
    );
    let message_path = fix.path("message.eml");
    std::fs::write(&message_path, message).unwrap();
    let out = fix.ctl(&[
        "request",
        "verify",
        "--username",
        "alice",
        "--message",
        &message_path,
    ]);
    let text = body(&out);
    assert!(!out.status.success(), "{text}");
    assert!(
        text.contains("unsigned text before the clearsigned block"),
        "{text}"
    );
    assert!(text.contains("please delete my account"), "{text}");
}

/// An unsigned message is refused: there is nothing to verify against the key.
#[test]
fn request_verify_refuses_an_unsigned_message() {
    let fix = Fix::new("request-verify-unsigned");
    fix.page_account("alice", json!({}));
    fix.mail_key("alice", GOOD_KEY);
    let message_path = fix.path("message.eml");
    std::fs::write(&message_path, "From: alice@kyriakon.net\n\nPlease.\n").unwrap();
    let out = fix.ctl(&[
        "request",
        "verify",
        "--username",
        "alice",
        "--message",
        &message_path,
    ]);
    assert!(!out.status.success());
    assert!(body(&out).contains("not clearsigned"), "{}", body(&out));
}

/// The record names the route that established the sender. A record without one,
/// or with a route outside the two, is refused and writes nothing.
#[test]
fn request_record_requires_and_persists_the_identity_route() {
    let fix = Fix::new("request-record-identity");
    fix.page_account("alice", json!({}));
    let record = |identity: Option<&str>| {
        let mut args = vec![
            "request",
            "record",
            "--username",
            "alice",
            "--kind",
            "access",
            "--received",
            "2026-10-01",
            "--evidence",
            "the account page",
        ];
        if let Some(identity) = identity {
            args.extend(["--identity", identity]);
        }
        fix.ctl(&args)
    };

    let out = record(None);
    assert!(!out.status.success());
    assert!(body(&out).contains("--identity"), "{}", body(&out));
    let out = record(Some("session-cookie"));
    assert!(!out.status.success());
    assert!(body(&out).contains("identity route"), "{}", body(&out));
    assert!(fix.read("accounts/alice/requests.jsonl").is_empty());

    let out = record(Some("mail-key"));
    assert!(out.status.success(), "{}", body(&out));
    let line: Value = serde_json::from_str(
        fix.read("accounts/alice/requests.jsonl")
            .lines()
            .next()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(line["identity"], "mail-key", "{line}");
}

/// A line written before the field existed names no route, and `request list`
/// says so rather than printing an empty one.
#[test]
fn request_list_marks_a_legacy_line_unrecorded() {
    let fix = Fix::new("request-list-unrecorded");
    fix.page_account("alice", json!({}));
    std::fs::create_dir_all(fix.dir.join("store/accounts/alice")).unwrap();
    std::fs::write(
        fix.dir.join("store/accounts/alice/requests.jsonl"),
        "{\"version\":1,\"id\":\"01ARZ3NDEKTSV4RRFFQ69G5FAV\",\
         \"username\":\"alice\",\"kind\":\"access\",\"received\":\"2026-10-01\",\
         \"evidence\":\"the account page\",\"relevant\":\"2026-10-01\",\
         \"due\":\"2026-11-01\"}\n",
    )
    .unwrap();
    let out = fix.ctl(&["request", "list"]);
    assert!(out.status.success(), "{}", body(&out));
    assert!(body(&out).contains("identity unrecorded"), "{}", body(&out));
}

/// A suspended account's lanes are the operator's takedown. The page shows both
/// masked off, and a member cannot tick one back on to republish the vhost.
#[test]
fn a_suspended_account_cannot_turn_a_published_lane_on() {
    let fix = Fix::new("account-serving-suspended");
    fix.page_account(
        "alice",
        json!({"site_served": true, "capsule_served": true}),
    );
    logging_script(&fix, "lapse-user.sh");
    logging_script(&fix, "provision-member-web.sh");
    logging_script(&fix, "provision-member-capsule.sh");
    logging_script(&fix, "cron-apply.sh");
    let out = fix.ctl(&["suspend", "alice", "--reason", "test suspension"]);
    assert!(out.status.success(), "{}", body(&out));

    fix.file_page_action("serving", "alice", json!({"http": true, "gemini": false}));
    assert!(fix.drain().status.success());
    assert!(
        fix.journal().contains("cannot turn a published lane on"),
        "{}",
        fix.journal()
    );
    assert!(
        !fix.scripts_log().contains("provision-member-web.sh alice"),
        "the refusal republished the web lane: {}",
        fix.scripts_log()
    );
    let account = fix.account("alice");
    assert_eq!(
        account["site_served"],
        json!(true),
        "the refused intent changed the record: {account}"
    );
}

/// Cancelling a card closure restores the renewal the closure stopped, and a
/// second cancellation attempt sends nothing. The stored flag is cleared only
/// after the processor answers.
#[test]
fn cancelling_a_card_closure_restores_the_renewal() {
    let fix = Fix::new("cancel-close-renewal");
    fix.card_account("alice", Some("2027-10-02"));
    logging_script(&fix, "stripe-api.sh");

    fix.file_close("alice");
    assert!(fix.drain().status.success());
    assert_eq!(
        fix.scripts_log()
            .matches("stripe-api.sh cancel sub_example")
            .count(),
        1,
        "{}",
        fix.scripts_log()
    );
    assert_eq!(
        fix.account("alice")["closing_stopped_renewal"],
        json!(true),
        "the closure did not record that it stopped the renewal: {}",
        fix.account("alice")
    );

    fix.file_page_action("cancel-close", "alice", json!({}));
    assert!(fix.drain().status.success());
    assert_eq!(
        fix.scripts_log()
            .matches("stripe-api.sh resume sub_example")
            .count(),
        1,
        "{}",
        fix.scripts_log()
    );
    let account = fix.account("alice");
    assert_eq!(account["state"], json!("active"), "{account}");
    assert_eq!(
        account["payment"]["stripe"]["cancel_at_period_end"],
        json!(false),
        "{account}"
    );
    assert!(
        account.get("closing_stopped_renewal").is_none(),
        "the closure marker stayed: {account}"
    );

    // A cancel-close with no closure to cancel makes no processor call.
    fix.file_page_action("cancel-close", "alice", json!({}));
    assert!(fix.drain().status.success());
    assert_eq!(
        fix.scripts_log()
            .matches("stripe-api.sh resume sub_example")
            .count(),
        1,
        "a second cancellation resumed twice: {}",
        fix.scripts_log()
    );
}

/// A renewal the member stopped before closing stays stopped: the closure was
/// not the call that stopped it, so cancelling the closure does not resume it.
#[test]
fn cancelling_a_closure_does_not_resume_a_renewal_stopped_earlier() {
    let fix = Fix::new("cancel-close-renewal-prior");
    fix.card_account("alice", Some("2027-10-02"));
    fix.amend_account("alice", |account| {
        account["payment"]["stripe"]["cancel_at_period_end"] = json!(true);
    });
    logging_script(&fix, "stripe-api.sh");

    fix.file_close("alice");
    assert!(fix.drain().status.success());
    assert!(
        !fix.scripts_log()
            .contains("stripe-api.sh cancel sub_example"),
        "the closure stopped an already stopped renewal: {}",
        fix.scripts_log()
    );
    assert!(
        fix.account("alice")
            .get("closing_stopped_renewal")
            .is_none(),
        "{}",
        fix.account("alice")
    );

    fix.file_page_action("cancel-close", "alice", json!({}));
    assert!(fix.drain().status.success());
    assert!(
        !fix.scripts_log()
            .contains("stripe-api.sh resume sub_example"),
        "the cancellation resumed a renewal the member stopped: {}",
        fix.scripts_log()
    );
    assert_eq!(
        fix.account("alice")["payment"]["stripe"]["cancel_at_period_end"],
        json!(true),
        "{}",
        fix.account("alice")
    );
}

/// A failed resume leaves the closure in place, so the retry repeats it; a
/// successful retry restores the account and clears the flag.
#[test]
fn a_failed_resume_leaves_the_closure_retryable() {
    let fix = Fix::new("cancel-close-renewal-fail");
    fix.card_account("alice", Some("2027-10-02"));
    let log = fix.path("scripts.log");
    fix.script(
        "stripe-api.sh",
        &format!(
            "#!/bin/sh\n\
             printf 'stripe-api.sh %s\\n' \"$*\" >> '{log}'\n\
             [ \"$1\" = resume ] && {{ echo 'the processor is down' >&2; exit 1; }}\n\
             exit 0\n"
        ),
    );

    fix.file_close("alice");
    assert!(fix.drain().status.success());
    fix.file_page_action("cancel-close", "alice", json!({}));
    assert!(fix.drain().status.success());
    assert_eq!(fix.account("alice")["state"], json!("closing"));
    assert_eq!(fix.intents().len(), 1, "{:?}", fix.intents());
    assert!(
        fix.failed_note().contains("the processor is down"),
        "{}",
        fix.failed_note()
    );
    assert_eq!(
        fix.account("alice")["payment"]["stripe"]["cancel_at_period_end"],
        json!(true),
        "the flag was cleared without the processor answering"
    );

    logging_script(&fix, "stripe-api.sh");
    fix.age_failures();
    assert!(fix.drain().status.success());
    assert_eq!(fix.account("alice")["state"], json!("active"));
    assert_eq!(
        fix.account("alice")["payment"]["stripe"]["cancel_at_period_end"],
        json!(false)
    );
}
