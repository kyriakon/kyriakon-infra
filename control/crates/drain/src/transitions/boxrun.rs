//! The box's plumbing: run the repository's privileged scripts, write the mail
//! and upload keys those scripts read, and choose the address an account's
//! notices go to.
//!
//! The job modules that provision accounts, publish keys or run a box script
//! call these. A script is run by argv only, with the PATH the box's packages
//! live on.

use kyriakon_control_core::config::DrainConfig;
use kyriakon_control_core::flow::validate;
use kyriakon_control_core::flow::Reason;
use kyriakon_control_core::store::{self, KeyRecord, Record, Store};
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;
use std::process::Stdio;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

/// A script, a key file, or an address the drain could not use.
#[derive(Debug)]
pub enum Error {
    /// The configured script could not be started.
    Spawn {
        script: PathBuf,
        source: std::io::Error,
    },
    /// The script ran and exited non-zero.
    Exited {
        script: PathBuf,
        status: std::process::ExitStatus,
        stderr: String,
    },
    /// The script's stdin pipe was not created.
    NoStdin { script: PathBuf },
    /// The upload key material is empty.
    EmptyKeyMaterial { username: String },
    /// The application carries no mail key, so the account could not receive
    /// mail.
    NoMailKey { username: String },
    /// A mail key's mailbox is not a name the box can serve.
    MailKeyMailbox { localpart: String, source: Reason },
    /// A mail key's material is empty.
    MailKeyEmpty { localpart: String },
    /// The address outside the platform does not pass the platform's rules.
    OutsideAddress { address: String, source: Reason },
    /// A key file could not be created, written or chmodded.
    Io {
        context: &'static str,
        path: PathBuf,
        source: std::io::Error,
    },
    /// The store failed while writing a key.
    Store(store::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Spawn { script, source } => {
                write!(f, "cannot run {}: {source}", script.display())
            }
            Error::Exited {
                script,
                status,
                stderr,
            } => write!(f, "{} exited {status}: {stderr}", script.display()),
            Error::NoStdin { script } => write!(f, "{} has no stdin", script.display()),
            Error::EmptyKeyMaterial { username } => {
                write!(f, "the upload key material for {username} is empty")
            }
            Error::NoMailKey { username } => write!(
                f,
                "the application for {username} carries no mail key, so the account could not \
                 receive mail"
            ),
            Error::MailKeyMailbox { localpart, source } => {
                write!(f, "the mail key's mailbox {localpart:?}: {source}")
            }
            Error::MailKeyEmpty { localpart } => {
                write!(f, "the mail key for {localpart} is empty")
            }
            Error::OutsideAddress { address, source } => {
                write!(f, "the address outside the platform {address:?}: {source}")
            }
            Error::Io {
                context,
                path,
                source,
            } => write!(f, "cannot {context} {}: {source}", path.display()),
            Error::Store(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Spawn { source, .. } | Error::Io { source, .. } => Some(source),
            Error::Store(error) => Some(error),
            Error::MailKeyMailbox { source, .. } | Error::OutsideAddress { source, .. } => {
                Some(source)
            }
            Error::Exited { .. }
            | Error::NoStdin { .. }
            | Error::EmptyKeyMaterial { .. }
            | Error::NoMailKey { .. }
            | Error::MailKeyEmpty { .. } => None,
        }
    }
}

impl From<store::Error> for Error {
    fn from(error: store::Error) -> Self {
        Error::Store(error)
    }
}

/// Run one of the repository's privileged scripts by its configured path and
/// hand back what it wrote. It is called with argv only: there is no shell
/// anywhere in the drain, and every value that reaches it was validated first.
pub(super) async fn spawn_script(
    cfg: &DrainConfig,
    name: &str,
    args: &[&str],
) -> Result<std::process::Output, Error> {
    let path = PathBuf::from(format!("{}/{}", cfg.scripts.trim_end_matches('/'), name));
    // The drain runs from root cron, whose PATH is /usr/bin:/bin, and the scripts
    // it runs reach the packages in /usr/local: without this, a provision's
    // reload call cannot find gmid, refuses, and fails the whole approval.
    Command::new(&path)
        .args(args)
        .env(
            "PATH",
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/sbin:/usr/bin:/bin",
        )
        .output()
        .await
        .map_err(|source| Error::Spawn {
            script: path,
            source,
        })
}

/// Run a script and refuse a non-zero exit, naming what it said.
pub(super) async fn run_script(cfg: &DrainConfig, name: &str, args: &[&str]) -> Result<(), Error> {
    let out = spawn_script(cfg, name, args).await?;
    if !out.status.success() {
        return Err(script_error(cfg, name, &out));
    }
    Ok(())
}

/// Run a script with its secret on stdin, so it never reaches `ps`'s argv view.
/// `set-mail-password.sh` is the caller: a bcrypt hash in argv is readable by
/// every local account on OpenBSD.
pub(super) async fn run_script_with_stdin(
    cfg: &DrainConfig,
    name: &str,
    args: &[&str],
    input: &[u8],
) -> Result<(), Error> {
    let out = spawn_script_with_stdin(cfg, name, args, input).await?;
    if !out.status.success() {
        return Err(script_error(cfg, name, &out));
    }
    Ok(())
}

/// Spawn a script, write `input` to its stdin, and collect its output. stdin is
/// closed after the write, so a script that reads until EOF does not hang.
pub(super) async fn spawn_script_with_stdin(
    cfg: &DrainConfig,
    name: &str,
    args: &[&str],
    input: &[u8],
) -> Result<std::process::Output, Error> {
    let path = PathBuf::from(format!("{}/{}", cfg.scripts.trim_end_matches('/'), name));
    let mut child = Command::new(&path)
        .args(args)
        .env(
            "PATH",
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/sbin:/usr/bin:/bin",
        )
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|source| Error::Spawn {
            script: path.clone(),
            source,
        })?;
    let Some(mut stdin) = child.stdin.take() else {
        return Err(Error::NoStdin { script: path });
    };
    if let Err(source) = stdin.write_all(input).await {
        let _ = child.kill().await;
        return Err(Error::Spawn {
            script: path,
            source,
        });
    }
    drop(stdin);
    child
        .wait_with_output()
        .await
        .map_err(|source| Error::Spawn {
            script: path,
            source,
        })
}

/// Stop a card subscription's renewal before the record that names it goes, so
/// a closed or erased member is not charged on the next anniversary. `true`
/// means the API was asked; a missing subscription, one already set to stop at
/// the period's end, and a canceled one are all the state this wants, so they
/// send nothing.
pub(super) async fn cancel_stripe_if_active(
    cfg: &DrainConfig,
    stripe: &store::StripeBilling,
) -> Result<bool, Error> {
    let Some(subscription) = stripe.subscription.as_deref() else {
        return Ok(false);
    };
    if !stripe.renews() {
        return Ok(false);
    }
    run_script(
        cfg,
        "stripe-api.sh",
        &["cancel", subscription, &cfg.stripe_api_key],
    )
    .await?;
    Ok(true)
}

/// Restore the renewal a closure stopped. Called only when the closure was the
/// call that stopped it, so a renewal the member had already stopped stays
/// stopped. A subscription that is already canceled has no renewal to restore;
/// the account state is restored without a processor call. `true` means the API
/// was asked.
pub(super) async fn resume_stripe_if_stopped(
    cfg: &DrainConfig,
    stripe: &store::StripeBilling,
) -> Result<bool, Error> {
    let Some(subscription) = stripe.subscription.as_deref() else {
        return Ok(false);
    };
    if stripe.status.as_deref() == Some("canceled") {
        return Ok(false);
    }
    run_script(
        cfg,
        "stripe-api.sh",
        &["resume", subscription, &cfg.stripe_api_key],
    )
    .await?;
    Ok(true)
}

/// Run a script and tolerate one known refusal, named by the message it prints.
/// `add-user.sh` exits non-zero when the account already exists, which is the
/// state a run that died after it leaves and the state a retry has to get past.
pub(super) async fn run_script_tolerating(
    cfg: &DrainConfig,
    name: &str,
    args: &[&str],
    tolerate: &str,
) -> Result<(), Error> {
    let out = spawn_script(cfg, name, args).await?;
    if out.status.success() || String::from_utf8_lossy(&out.stderr).contains(tolerate) {
        return Ok(());
    }
    Err(script_error(cfg, name, &out))
}

pub(super) fn script_error(cfg: &DrainConfig, name: &str, out: &std::process::Output) -> Error {
    let script = PathBuf::from(format!("{}/{}", cfg.scripts.trim_end_matches('/'), name));
    Error::Exited {
        script,
        status: out.status,
        stderr: String::from_utf8_lossy(&out.stderr).trim().to_string(),
    }
}

/// Write the member's upload key where `provision-member.sh` reads it, in the
/// store's own `keys/` directory, root-owned like the rest of the drain's half.
pub(super) async fn write_public_key(
    store: &Store,
    username: &str,
    material: &str,
) -> Result<(), Error> {
    let body = material.trim();
    if body.is_empty() {
        return Err(Error::EmptyKeyMaterial {
            username: username.to_string(),
        });
    }
    store.ensure_dir("keys").await?;
    let mut bytes = body.as_bytes().to_vec();
    bytes.push(b'\n');
    store
        .write_record("keys", &format!("{username}.pub"), &bytes)
        .await?;
    Ok(())
}

/// The localpart a mail key is published and served under: the mailbox when the
/// application named one, and the account's own name otherwise. The keyring file,
/// the published file and the branch the change is opened on all take it.
fn mail_key_localpart<'a>(username: &'a str, key: &'a KeyRecord) -> &'a str {
    if key.mailbox.is_empty() {
        username
    } else {
        key.mailbox.as_str()
    }
}

/// Publish the member's mail keys into the box keyring the encrypting LMTP reads,
/// one `<localpart>.asc` each, before any path can deliver to the account. The
/// file is created once and then left alone, so the drift check's age for it is
/// the moment this service first wrote it. Delivery fails closed without the key,
/// so an application that carries none is refused rather than made into an
/// account whose mail bounces.
pub(super) async fn publish_mail_keys(
    cfg: &DrainConfig,
    username: &str,
    keys: &[KeyRecord],
) -> Result<(), Error> {
    if keys.is_empty() {
        return Err(Error::NoMailKey {
            username: username.to_string(),
        });
    }
    let dir = std::path::Path::new(&cfg.keyring_dir);
    std::fs::create_dir_all(dir).map_err(|source| Error::Io {
        context: "create",
        path: dir.to_path_buf(),
        source,
    })?;
    for key in keys {
        let localpart = mail_key_localpart(username, key);
        if let Some(source) = validate::username_shape(localpart) {
            return Err(Error::MailKeyMailbox {
                localpart: localpart.to_string(),
                source,
            });
        }
        let body = key.material.trim();
        if body.is_empty() {
            return Err(Error::MailKeyEmpty {
                localpart: localpart.to_string(),
            });
        }
        let path = kyriakon_control_core::mail::keycheck::keyring_file(&cfg.keyring_dir, localpart);
        let mut bytes = body.as_bytes().to_vec();
        bytes.push(b'\n');
        // Written only when the bytes differ. The drift check's seven days for an
        // unpublished key are the age of this file, and the publish runs after
        // this in the same transition, so a retry whose publish failed must leave
        // the file, and its mtime, exactly as they are. Rewriting an identical
        // file would restart that window on every retry and it would never close.
        let same = std::fs::read(&path)
            .map(|have| have == bytes)
            .unwrap_or(false);
        if !same {
            // A sibling candidate and a rename, never a write over the live
            // file: the encrypting daemon reads the entry on every save and
            // takes no lock, so it must see the complete old key or the
            // complete new one, and a failed staging write must leave the old
            // one live.
            let dir = path.parent().unwrap_or_else(|| std::path::Path::new("."));
            let candidate = dir.join(format!(
                ".{}.drain.{}.{}",
                path.file_name()
                    .and_then(|name| name.to_str())
                    .unwrap_or("key"),
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or_default()
            ));
            let result: Result<(), Error> = (|| {
                let mut file = OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .mode(0o644)
                    .open(&candidate)
                    .map_err(|source| Error::Io {
                        context: "create the candidate for",
                        path: candidate.clone(),
                        source,
                    })?;
                file.write_all(&bytes).map_err(|source| Error::Io {
                    context: "write the candidate for",
                    path: candidate.clone(),
                    source,
                })?;
                // `.mode` at creation is masked by the process umask; the
                // encrypting daemon reads the entry as it finds it.
                std::fs::set_permissions(&candidate, std::fs::Permissions::from_mode(0o644))
                    .map_err(|source| Error::Io {
                        context: "set the mode on the candidate for",
                        path: candidate.clone(),
                        source,
                    })?;
                file.sync_all().map_err(|source| Error::Io {
                    context: "sync the candidate for",
                    path: candidate.clone(),
                    source,
                })?;
                std::fs::rename(&candidate, &path).map_err(|source| Error::Io {
                    context: "replace",
                    path: path.clone(),
                    source,
                })?;
                // The rename is durable only after the directory is synced.
                if let Ok(dir) = File::open(dir) {
                    let _ = dir.sync_all();
                }
                Ok(())
            })();
            if result.is_err() {
                let _ = std::fs::remove_file(&candidate);
            }
            result?;
        }
        // deploy-mail installs the tracked keys 0644, and the drift check and the
        // encrypting daemon both read them as they find them.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).map_err(
            |source| Error::Io {
                context: "set the mode on",
                path: path.clone(),
                source,
            },
        )?;
    }
    Ok(())
}

/// Offer the member's mail keys to the published set, one `keys/<localpart>.asc`
/// each, by opening a change against the public repository through
/// scripts/publish-mail-key.sh, which holds the mechanism and the token.
///
/// This runs after the keyring write and after the member is built, and before
/// the account record and the notice. Nothing about the publish may stand between
/// the member and their mail: the box keyring is what delivers, so a failed
/// publish costs the member nothing, while its failure is loud and its retry
/// leaves the keyring file, and the drift check's seven days, untouched. The
/// window in check-keyring-drift.sh is the backstop for one that never succeeds.
pub(super) async fn publish_mail_keys_publicly(
    cfg: &DrainConfig,
    username: &str,
    keys: &[KeyRecord],
) -> Result<(), Error> {
    let dir = cfg.keyring_dir.trim_end_matches('/');
    for key in keys {
        let localpart = mail_key_localpart(username, key);
        let path = kyriakon_control_core::mail::keycheck::keyring_file(dir, localpart)
            .display()
            .to_string();
        run_script(
            cfg,
            "publish-mail-key.sh",
            &[localpart, path.as_str(), cfg.keyring_publish_token.as_str()],
        )
        .await?;
    }
    Ok(())
}

/// The address the applicant gave outside the platform, revalidated here because
/// it was written by the unprivileged half and is about to become a mail header.
/// `None` when none was given.
pub(super) fn outside_address(record: &Record) -> Result<Option<String>, Error> {
    match record.outside_address.as_deref() {
        Some(addr) => {
            if let Some(source) = validate::address(addr) {
                return Err(Error::OutsideAddress {
                    address: addr.to_string(),
                    source,
                });
            }
            Ok(Some(addr.to_string()))
        }
        None => Ok(None),
    }
}

/// The address an approval notice goes to: the applicant's own outside address,
/// or the mailbox the approval just created.
pub(super) fn recipient(record: &Record, username: &str) -> Result<String, Error> {
    Ok(outside_address(record)?.unwrap_or_else(|| format!("{username}@kyriakon.net")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transitions::test_support::quota_config;

    /// The cancel is sent once for a subscription that still renews, and never
    /// for the three states that are already the answer: no subscription, one
    /// stopped at the period's end, and a canceled one.
    #[tokio::test]
    async fn a_cancel_is_sent_only_for_a_subscription_that_still_renews() {
        let dir = std::env::temp_dir().join(format!("control-cancel-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("bin")).unwrap();
        let log = dir.join("sent");
        let script = dir.join("bin/stripe-api.sh");
        std::fs::write(
            &script,
            format!("#!/bin/sh\necho \"$*\" >> '{}'\n", log.display()),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let cfg = quota_config(&dir);

        let live = store::StripeBilling {
            subscription: Some("sub_example".to_string()),
            status: Some("active".to_string()),
            ..Default::default()
        };
        assert!(cancel_stripe_if_active(&cfg, &live).await.unwrap());
        for stopped in [
            store::StripeBilling::default(),
            store::StripeBilling {
                subscription: Some("sub_example".to_string()),
                cancel_at_period_end: true,
                ..Default::default()
            },
            store::StripeBilling {
                subscription: Some("sub_example".to_string()),
                status: Some("canceled".to_string()),
                ..Default::default()
            },
        ] {
            assert!(!cancel_stripe_if_active(&cfg, &stopped).await.unwrap());
        }
        let sent = std::fs::read_to_string(&log).unwrap();
        assert_eq!(sent.lines().count(), 1, "{sent}");
        assert!(sent.starts_with("cancel sub_example"), "{sent}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A rotation whose staging write fails leaves the live certificate exactly
    /// as it was: a save reads the complete old key, never a truncated one.
    #[tokio::test]
    async fn a_failed_key_staging_leaves_the_live_key_untouched() {
        use std::os::unix::fs::MetadataExt;

        // Root ignores the read-only directory this test uses to make the
        // candidate's creation fail, so there is no failure to observe.
        if unsafe { libc::geteuid() } == 0 {
            eprintln!("skipped: root can write in a read-only keyring directory");
            return;
        }
        let dir = std::env::temp_dir().join(format!(
            "control-keyring-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let keyring = dir.join("keyring");
        std::fs::create_dir_all(&keyring).unwrap();
        let cfg = quota_config(&dir);
        let key = |material: &str| KeyRecord {
            mailbox: "alice".to_string(),
            fingerprint: "fingerprint".to_string(),
            material: material.to_string(),
            verdict: "works".to_string(),
        };
        let live = keyring.join("alice.asc");

        publish_mail_keys(&cfg, "alice", &[key("old")])
            .await
            .unwrap();
        assert_eq!(std::fs::read(&live).unwrap(), b"old\n");
        let first = std::fs::metadata(&live).unwrap();

        // Publishing the same bytes again is a no-op: the drift check's age for
        // an unpublished key is this file's, so a retry must not replace it.
        publish_mail_keys(&cfg, "alice", &[key("old")])
            .await
            .unwrap();
        assert_eq!(std::fs::metadata(&live).unwrap().ino(), first.ino());

        // A staging write that cannot be made fails before the live file is
        // touched, leaving the old certificate whole and readable.
        std::fs::set_permissions(&keyring, std::fs::Permissions::from_mode(0o500)).unwrap();
        assert!(publish_mail_keys(&cfg, "alice", &[key("new")])
            .await
            .is_err());
        std::fs::set_permissions(&keyring, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(std::fs::read(&live).unwrap(), b"old\n");
        assert_eq!(
            std::fs::metadata(&live).unwrap().permissions().mode() & 0o777,
            0o644
        );

        std::fs::remove_dir_all(&dir).unwrap();
    }
}
