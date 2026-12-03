//! Prepare a whole apex view after the drain settles delivery state. Rotation
//! replaces the live key before updating the account fingerprint; deletion
//! removes the exact virtual route before deleting the account. The responder
//! witnesses both files, so even an interrupted pass cannot serve the old view.

pub mod error;

use std::collections::HashSet;
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use kyriakon_control_core::account::state::AccountState;
use kyriakon_control_core::config::DrainConfig;
use kyriakon_control_core::flow::validate::username_shape;
use kyriakon_control_core::mail::pgp;
use kyriakon_control_core::mail::table::Table;
use kyriakon_control_core::store::{journal::Journal, Account, Store};
use kyriakon_control_core::wkd::{self, Active, Entry, Sources, Stamp, DOMAIN, MAX_KEY};
use time::OffsetDateTime;

use crate::transitions::{self, Error};
use error::Error as WkdError;

// A lease, not the pass's cadence: every answer also depends on the table and
// key stamps, so this only bounds how long a stopped drain can leave the last
// good view up. It must outlast a slow pass (a forge publish, a queued notice).
const VIEW_LIFETIME: u64 = 900;
// shortcut: one pass builds the apex view; move it to its own worker if the
// keyring outgrows the budget between drain ticks.
const REBUILD_BUDGET: Duration = Duration::from_secs(30);
const KEY_BUDGET: Duration = Duration::from_secs(4);

pub(super) async fn publish(cfg: &DrainConfig, store: &Store, journal: &Journal) {
    let dir = wkd::directory(Path::new(&cfg.public_root));
    let result = match wkd::enabled(&dir) {
        Ok(true) => match tokio::time::timeout(REBUILD_BUDGET, reconcile(cfg, store, &dir)).await {
            Ok(result) => result,
            Err(_) => Err(WkdError::ReconcileTimedOut {
                budget: REBUILD_BUDGET,
            }
            .into()),
        },
        Ok(false) => return,
        Err(e) => Err(at("read the WKD enable file", &dir.join("enabled"), e)),
    };
    match result {
        Ok(faults) => {
            for (name, error) in faults {
                report_once(cfg, store, journal, &format!("wkd:{name}"), &error).await;
            }
        }
        Err(e) => {
            // If the filesystem also refuses withdrawal, the live file guards
            // still reject changed inputs, and the witness is short-lived.
            if let Err(withdraw) = fs::remove_file(dir.join("active")) {
                if withdraw.kind() != io::ErrorKind::NotFound {
                    at("withdraw the failed WKD view", &dir, withdraw).report("WKD");
                }
            }
            report_once(cfg, store, journal, DOMAIN, &e).await;
        }
    }
}

/// Report a fault once per distinct message. The journal keeps every failure
/// line and is read whole at the start of each pass, so re-writing an unchanged
/// fault every minute would grow it without telling the operator anything new.
async fn report_once(cfg: &DrainConfig, store: &Store, journal: &Journal, id: &str, error: &Error) {
    let message = error.to_string();
    if journal.failures(id).2.as_deref() == Some(message.as_str()) {
        return;
    }
    transitions::report_failure(cfg, store, journal, id, "wkd", error).await;
}

async fn reconcile(
    cfg: &DrainConfig,
    store: &Store,
    dir: &Path,
) -> Result<Vec<(String, Error)>, Error> {
    let sources = Sources {
        virtuals: PathBuf::from(&cfg.virtuals),
        keyring_dir: PathBuf::from(&cfg.keyring_dir),
    };
    let virtuals_before = stamp(&sources.virtuals)?;
    let virtuals = Table::at(&cfg.virtuals)
        .and_then(|table| table.exact_routes(DOMAIN))
        .map_err(|e| Error::context("read the applied WKD addresses", e))?;
    let passwd_path = Path::new(&cfg.passwd);
    let passwd = fs::read_to_string(passwd_path).map_err(|e| at("read", passwd_path, e))?;
    let provisioned: HashSet<_> = passwd
        .lines()
        .filter_map(|line| line.split_once(':').map(|(name, _)| name))
        .collect();

    let active_path = dir.join("active");
    let previous = wkd::read_json::<Active>(&active_path)
        .ok()
        .filter(|active| wkd::valid_generation(&active.generation));
    prune(dir, previous.as_ref())?;
    let generation = wkd::generation_id();
    let stage = dir.join(&generation);
    fs::create_dir(&stage).map_err(|e| at("create WKD generation", &stage, e))?;
    let mut faults = Vec::new();
    for name in store.list("accounts").await? {
        if username_shape(&name).is_some() || !provisioned.contains(name.as_str()) {
            continue;
        }
        let Some(account) = store.account(&name).await? else {
            continue;
        };
        if account.username != name {
            return Err(WkdError::AccountNameMismatch {
                directory: name,
                recorded: account.username,
            }
            .into());
        }
        if account.decision != "approve"
            || account.group.is_some()
            || account.hold_until.is_some()
            || matches!(account.lifecycle(), AccountState::Held)
        {
            continue;
        }
        // This tier's approval authorizes exactly its platform address. A site,
        // bare role route, forwarding target or arbitrary key UID cannot add one.
        let address = format!("{name}@{DOMAIN}");
        let hash = wkd::hash(&name);
        match virtuals.get(&address) {
            Some(Some(target)) if target == &name => {}
            Some(None) => {
                write_file(&stage.join(format!("{hash}.fault")), b"")?;
                faults.push((
                    name,
                    WkdError::AmbiguousRoute {
                        path: sources.virtuals.clone(),
                    }
                    .into(),
                ));
                continue;
            }
            _ => continue,
        }
        let key = sources.key(&name);
        let prepared =
            match tokio::time::timeout(KEY_BUDGET, prepare(cfg, &account, &key, &address)).await {
                Ok(result) => result,
                Err(_) => Err(WkdError::VerifyKeyTimedOut {
                    path: key.clone(),
                    budget: KEY_BUDGET,
                }
                .into()),
            };
        match prepared {
            Ok(Some((entry, bytes))) => {
                write_file(&stage.join(format!("{hash}.pgp")), &bytes)?;
                write_json(&stage.join(format!("{hash}.json")), &entry)?;
            }
            Ok(None) => {}
            Err(error) => {
                write_file(&stage.join(format!("{hash}.fault")), b"")?;
                faults.push((name, error));
            }
        }
    }

    // The drain lock serializes account changes; deploy and the mail table
    // CLI can write separately. A moved table invalidates even known misses.
    if stamp(&sources.virtuals)? != virtuals_before {
        return Err(WkdError::RouteTableChanged {
            path: sources.virtuals,
        }
        .into());
    }
    fs::set_permissions(&stage, Permissions::from_mode(0o755))
        .map_err(|e| at("set WKD generation permissions", &stage, e))?;
    sync_dir(&stage)?;
    let pending = dir.join(format!(".active-{generation}"));
    write_json(
        &pending,
        &Active {
            generation,
            virtuals: virtuals_before,
            checked_until: OffsetDateTime::now_utc().unix_timestamp().max(0) as u64 + VIEW_LIFETIME,
        },
    )?;
    fs::rename(&pending, &active_path)
        .map_err(|e| at("activate the WKD generation", &active_path, e))?;
    sync_dir(dir)?;
    Ok(faults)
}

async fn prepare(
    cfg: &DrainConfig,
    account: &Account,
    path: &Path,
    address: &str,
) -> Result<Option<(Entry, Vec<u8>)>, Error> {
    let Some(fingerprint) = account.mail_key.as_deref().filter(|f| !f.is_empty()) else {
        return Ok(None);
    };
    let file = match wkd::open_regular(path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(at("open the WKD source key", path, e)),
    };
    let meta = file
        .metadata()
        .map_err(|e| at("stat the WKD source key", path, e))?;
    let source =
        Stamp::from_metadata(&meta).map_err(|e| at("verify the WKD source key", path, e))?;
    let limit = MAX_KEY as u64;
    if meta.len() > limit {
        return Err(WkdError::SourceKeyTooLarge {
            path: path.into(),
            limit,
        }
        .into());
    }
    let mut armor = String::new();
    file.take(limit + 1)
        .read_to_string(&mut armor)
        .map_err(|e| at("read the WKD source key", path, e))?;
    if armor.len() > MAX_KEY {
        return Err(WkdError::SourceKeyTooLarge {
            path: path.into(),
            limit,
        }
        .into());
    }
    if stamp(path)? != source {
        return Err(WkdError::SourceKeyChanged { path: path.into() }.into());
    }
    let certificate = pgp::wkd_certificate(&cfg.gpg, &armor, fingerprint, address)
        .await
        .map_err(|e| Error::Core(kyriakon_control_core::Error::Mail(e)))?;
    let Some((bytes, expires_at)) = certificate else {
        return Ok(None);
    };
    if stamp(path)? != source {
        return Err(WkdError::SourceKeyChanged { path: path.into() }.into());
    }
    if bytes.is_empty() {
        return Err(WkdError::EmptyCertificate { path: path.into() }.into());
    }
    if bytes.len() > MAX_KEY {
        return Err(WkdError::CertificateTooLarge {
            path: path.into(),
            limit: MAX_KEY,
        }
        .into());
    }
    Ok(Some((
        Entry {
            account: account.username.clone(),
            instance: account.created_at.clone(),
            source,
            expires_at,
        },
        bytes,
    )))
}

// Keep the active view while building its replacement. A candidate abandoned
// by a killed pass has no active pointer and can simply be collected next run.
fn prune(dir: &Path, active: Option<&Active>) -> Result<(), Error> {
    for entry in fs::read_dir(dir).map_err(|e| at("list WKD generations", dir, e))? {
        let entry = entry.map_err(|e| at("read a WKD generation", dir, e))?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let path = entry.path();
        if wkd::valid_generation(name) && active.is_none_or(|a| a.generation != name) {
            fs::remove_dir_all(&path)
                .map_err(|e| at("remove the inactive WKD generation", &path, e))?;
        } else if name
            .strip_prefix(".active-")
            .is_some_and(wkd::valid_generation)
        {
            fs::remove_file(&path).map_err(|e| at("remove the abandoned WKD pointer", &path, e))?;
        }
    }
    Ok(())
}

fn stamp(path: &Path) -> Result<Stamp, Error> {
    Stamp::of(path).map_err(|e| at("verify WKD source identity", path, e))
}

fn write_json(path: &Path, value: &impl serde::Serialize) -> Result<(), Error> {
    let bytes =
        serde_json::to_vec(value).map_err(|e| Error::context("encode WKD generation data", e))?;
    write_file(path, &bytes)
}

fn write_file(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    let write = || -> io::Result<()> {
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(bytes)?;
        file.set_permissions(Permissions::from_mode(0o644))?;
        file.sync_all()
    };
    write().map_err(|e| at("write WKD generation data", path, e))
}

fn sync_dir(path: &Path) -> Result<(), Error> {
    File::open(path)
        .and_then(|f| f.sync_all())
        .map_err(|e| at("sync WKD generation data", path, e))
}

fn at(what: &'static str, path: &Path, source: io::Error) -> Error {
    Error::Core(kyriakon_control_core::Error::Io {
        what,
        path: Some(path.into()),
        source,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const ALICE: &str = include_str!("../../../../keygen/fixtures/platform-uid.asc");
    const OTHER: &str = include_str!("../../../../keygen/fixtures/generated-clean.asc");

    struct Fixture(PathBuf);

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn gpg_fixture_key(dir: &Path) -> String {
        let home = dir.join("gnupg");
        fs::create_dir(&home).unwrap();
        fs::set_permissions(&home, Permissions::from_mode(0o700)).unwrap();
        let run = |args: &[&str]| {
            let result = std::process::Command::new("gpg")
                .arg("--homedir")
                .arg(&home)
                .args([
                    "--batch",
                    "--no-options",
                    "--pinentry-mode",
                    "loopback",
                    "--passphrase",
                    "",
                ])
                .args(args)
                .output()
                .unwrap();
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
            result.stdout
        };
        run(&[
            "--quick-generate-key",
            "Rotated <alice@kyriakon.net>",
            "rsa2048",
            "encr",
            "0",
        ]);
        let armor = String::from_utf8(run(&["--armor", "--export"])).unwrap();
        let result = std::process::Command::new("gpgconf")
            .arg("--homedir")
            .arg(&home)
            .args(["--kill", "gpg-agent"])
            .output()
            .unwrap();
        assert!(result.status.success());
        armor
    }

    #[tokio::test]
    async fn wkd_reconciles_current_applied_individual_delivery_state() {
        // gpg-agent's Unix socket cannot fit under macOS's long TMPDIR.
        let fixture =
            Fixture(Path::new("/tmp").join(format!("kyriakon-wkd-{}", wkd::generation_id())));
        let root = &fixture.0;
        let mut cfg: DrainConfig =
            toml::from_str(include_str!("../../../../openbsd/etc/onboard/drain.toml")).unwrap();
        cfg.store_root = root.join("store").to_string_lossy().into_owned();
        cfg.public_root = root.join("www").to_string_lossy().into_owned();
        cfg.virtuals = root.join("virtuals").to_string_lossy().into_owned();
        cfg.passwd = root.join("passwd").to_string_lossy().into_owned();
        cfg.keyring_dir = root.join("keys").to_string_lossy().into_owned();
        cfg.gpg = "gpg".to_string();
        let enqueuer = root.join("sendmail");
        fs::create_dir(root).unwrap();
        fs::set_permissions(root, Permissions::from_mode(0o700)).unwrap();
        fs::write(&enqueuer, "#!/bin/sh\ncat >/dev/null\n").unwrap();
        fs::set_permissions(&enqueuer, Permissions::from_mode(0o700)).unwrap();
        cfg.sendmail = enqueuer.to_string_lossy().into_owned();
        cfg.reviewer = "operator@example.invalid".to_string();

        let dir = wkd::directory(Path::new(&cfg.public_root));
        let account_file = root.join("store/accounts/alice/account.json");
        let key = root.join("keys/alice.asc");
        fs::create_dir_all(account_file.parent().unwrap()).unwrap();
        fs::create_dir_all(key.parent().unwrap()).unwrap();
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            &cfg.passwd,
            "alice:*:1000:1000:Alice:/home/alice:/sbin/nologin\n",
        )
        .unwrap();
        let fingerprint = pgp::fingerprint(ALICE).unwrap();
        let other = pgp::fingerprint(OTHER).unwrap();
        let mut record = json!({
            "version": 1, "username": "alice", "state": "held",
            "decision": "approve", "decided_at": "2026-10-01T09:00:00Z",
            "rail": "no_charge", "no_charge": true, "created_at": "2026-10-01T09:00:00Z",
            "hold_until": "2026-10-15", "mail_key": fingerprint
        });
        let write_account = |record: &serde_json::Value| {
            fs::write(&account_file, serde_json::to_vec(record).unwrap()).unwrap();
        };
        write_account(&record);
        fs::write(&key, ALICE).unwrap();
        fs::write(&cfg.virtuals, "alice: alice\n").unwrap();
        let store = Store::new_for_test(&cfg.store_root);
        let journal = Journal::load(&store).await.unwrap();
        let active_path = dir.join("active");
        publish(&cfg, &store, &journal).await;
        assert!(!active_path.exists(), "a disabled view is never published");

        fs::write(dir.join("enabled"), b"").unwrap();
        let read_view = || {
            let active: Active = wkd::read_json(&active_path).unwrap();
            let generation = dir.join(active.generation);
            let hash = wkd::hash("alice");
            (
                generation.join(format!("{hash}.pgp")),
                generation.join(format!("{hash}.json")),
                generation.join(format!("{hash}.fault")),
            )
        };
        publish(&cfg, &store, &journal).await;
        assert!(!read_view().0.exists(), "a held mailbox is not published");

        record["state"] = json!("active");
        record.as_object_mut().unwrap().remove("hold_until");
        write_account(&record);
        publish(&cfg, &store, &journal).await;
        assert!(
            !read_view().0.exists(),
            "a bare SMTP route does not approve a mailbox address"
        );

        fs::write(
            &cfg.virtuals,
            "alice@kyriakon.net: alice\nALICE@KYRIAKON.NET: somebody\n",
        )
        .unwrap();
        publish(&cfg, &store, &journal).await;
        assert!(
            read_view().2.exists(),
            "an ambiguous exact route is never published"
        );
        let log = fs::read_to_string(root.join("store/journal.jsonl")).unwrap();
        assert!(log.contains("the WKD address has no unique target"));

        fs::write(&cfg.virtuals, "Alice@KYRIAKON.NET: alice\n").unwrap();
        publish(&cfg, &store, &journal).await;
        let (body, metadata, _) = read_view();
        let original = fs::read(body).unwrap();
        assert!(
            !original.is_empty() && original[0] & 0x80 != 0,
            "serve binary OpenPGP"
        );
        let entry: Entry = wkd::read_json(&metadata).unwrap();
        assert_eq!(entry.instance, "2026-10-01T09:00:00Z");

        record["rotation"] = json!({
            "fingerprint": other, "material": OTHER, "requested_at": "2026-11-20T09:00:00Z",
            "applies_at": "2026-11-23T09:00:00Z"
        });
        write_account(&record);
        publish(&cfg, &store, &journal).await;
        assert_eq!(
            fs::read(read_view().0).unwrap(),
            original,
            "pending rotation keeps the current key"
        );

        record.as_object_mut().unwrap().remove("rotation");
        for standing in ["suspended", "lapsed", "active"] {
            record["state"] = json!(standing);
            write_account(&record);
            publish(&cfg, &store, &journal).await;
            assert_eq!(
                fs::read(read_view().0).unwrap(),
                original,
                "{standing} still delivers"
            );
        }

        fs::write(root.join("replacement"), OTHER).unwrap();
        fs::rename(root.join("replacement"), &key).unwrap();
        assert_ne!(
            Stamp::of(&key).unwrap(),
            entry.source,
            "a crash after key replacement invalidates the view"
        );
        publish(&cfg, &store, &journal).await;
        assert!(
            !read_view().0.exists(),
            "a keyring/account fingerprint mismatch is withheld"
        );

        record["mail_key"] = json!(other);
        write_account(&record);
        publish(&cfg, &store, &journal).await;
        assert!(
            !read_view().0.exists(),
            "applied key without the recipient UID is a miss"
        );

        let rotated = gpg_fixture_key(root);
        let rotated_fingerprint = pgp::fingerprint(&rotated).unwrap();
        record["mail_key"] = json!(rotated_fingerprint);
        write_account(&record);
        fs::write(&key, rotated).unwrap();
        publish(&cfg, &store, &journal).await;
        let current = fs::read(read_view().0).unwrap();
        assert_ne!(
            current, original,
            "the next eligible rotation has its own published key"
        );

        fs::write(&key, "not a certificate").unwrap();
        publish(&cfg, &store, &journal).await;
        assert!(
            read_view().2.exists(),
            "unverifiable material is a fault, not a miss"
        );

        fs::write(&cfg.virtuals, "").unwrap();
        fs::remove_file(&account_file).unwrap();
        publish(&cfg, &store, &journal).await;
        assert!(
            !read_view().1.exists() && !read_view().2.exists(),
            "a deleted address is absent"
        );

        record["created_at"] = json!("2026-12-01T09:00:00Z");
        record["mail_key"] = json!(pgp::fingerprint(ALICE).unwrap());
        write_account(&record);
        fs::write(&cfg.virtuals, "alice@kyriakon.net: alice\n").unwrap();
        fs::write(&key, ALICE).unwrap();
        publish(&cfg, &store, &journal).await;
        let restored: Entry = wkd::read_json(&read_view().1).unwrap();
        assert_eq!(restored.instance, "2026-12-01T09:00:00Z");
        assert_ne!(
            restored.source, entry.source,
            "a reused name does not inherit the old witness"
        );
    }
}
