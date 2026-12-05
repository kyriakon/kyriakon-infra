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
use kyriakon_control_core::store::{journal::Journal, Account, GroupRecord, Store};
use kyriakon_control_core::wkd::{
    self, Active, Entry, RefreshState, Sources, Stamp, DOMAIN, MAX_KEY,
};
use time::OffsetDateTime;
use tokio::process::Command;

use crate::transitions::{self, Error};
use error::Error as WkdError;

// A lease, not the pass's cadence: every answer also depends on the table and
// key stamps, so this only bounds how long a stopped drain can leave the last
// good view up. It must outlast a slow pass (for example, a queued notice).
const VIEW_LIFETIME: u64 = 900;
// shortcut: one pass builds the apex view; move it to its own worker if the
// keyring outgrows the budget between drain ticks.
const REBUILD_BUDGET: Duration = Duration::from_secs(30);
const KEY_BUDGET: Duration = Duration::from_secs(4);

pub(super) async fn publish(cfg: &DrainConfig, store: &Store, journal: &Journal) {
    expire_challenges(store).await;
    publish_platform(cfg, store, journal).await;
    // One release switch: the apex marker turns on every hosted domain, and
    // clearing it turns them all off again. Groups keep no independent switch
    // beyond their own readiness.
    let platform = wkd::directory(Path::new(&cfg.public_root), DOMAIN);
    match wkd::enabled(&platform) {
        Ok(true) => publish_groups(cfg, store, journal).await,
        Ok(false) => disable_groups(cfg, store, journal).await,
        Err(e) => {
            transitions::report_failure(
                cfg,
                store,
                journal,
                "wkd",
                "wkd",
                &at("read the WKD enable file", &platform.join("enabled"), e),
            )
            .await;
        }
    }
}

/// Delete challenges whose hour has passed. An unaccepted challenge is public
/// key material the member uploaded, so it must not sit in the store forever.
async fn expire_challenges(store: &Store) {
    let Ok(names) = store.list("wkd-refresh").await else {
        return;
    };
    let now = OffsetDateTime::now_utc().unix_timestamp().max(0) as u64;
    for name in names {
        if let Some(id) = name.strip_suffix(".result") {
            if store
                .wkd_result(id)
                .await
                .ok()
                .flatten()
                .is_some_and(|result| result.delete_after <= now)
            {
                let _ = store.remove("wkd-refresh", &name).await;
            }
            continue;
        }
        let Some(id) = name.strip_suffix(".json") else {
            continue;
        };
        let expires = store
            .wkd_challenge(id)
            .await
            .ok()
            .flatten()
            .and_then(|text| serde_json::from_str::<wkd::RefreshChallenge>(&text).ok())
            .map(|challenge| challenge.expires);
        if expires.is_some_and(|expires| expires <= now) {
            let _ = store.remove_wkd_challenge(id).await;
        }
    }
}

/// Remove every hosted domain's marker while the release switch is off. The
/// trees stay for the next pass to replace; the responder answers 404.
async fn disable_groups(cfg: &DrainConfig, store: &Store, journal: &Journal) {
    let records = match group_records(store).await {
        Ok(records) => records,
        Err(e) => {
            report_once(cfg, store, journal, "groups", &e).await;
            return;
        }
    };
    for record in records {
        let dir = wkd::directory(Path::new(&cfg.public_root), &record.domain);
        if let Err(e) = withdraw_marker(&dir) {
            report_once(cfg, store, journal, &record.domain, &e).await;
        }
    }
}

async fn publish_platform(cfg: &DrainConfig, store: &Store, journal: &Journal) {
    let dir = wkd::directory(Path::new(&cfg.public_root), DOMAIN);
    match wkd::disabled(&dir) {
        Ok(true) => {
            if let Err(e) = remove_wkd_file(&dir, "active") {
                report_once(cfg, store, journal, DOMAIN, &e).await;
            }
            return;
        }
        Ok(false) => {}
        Err(e) => {
            report_once(
                cfg,
                store,
                journal,
                DOMAIN,
                &at("read the WKD disable file", &dir.join("disabled"), e),
            )
            .await;
            return;
        }
    }
    let result = match wkd::enabled(&dir) {
        Ok(true) => match tokio::time::timeout(REBUILD_BUDGET, reconcile(cfg, store, &dir)).await {
            Ok(result) => result,
            Err(_) => Err(WkdError::ReconcileTimedOut {
                domain: DOMAIN.to_string(),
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
            if let Err(withdraw) = remove_wkd_file(&dir, "active") {
                withdraw.report("WKD");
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

async fn publish_groups(cfg: &DrainConfig, store: &Store, journal: &Journal) {
    let records = match group_records(store).await {
        Ok(records) => records,
        Err(e) => {
            report_once(cfg, store, journal, "groups", &e).await;
            return;
        }
    };
    if let Err(e) = prune_domains(cfg, store, &records).await {
        report_once(cfg, store, journal, "groups", &e).await;
        return;
    }
    for record in &records {
        let domain = &record.domain;
        let dir = wkd::directory(Path::new(&cfg.public_root), domain);
        match wkd::disabled(&dir) {
            Ok(true) => {
                // The operator's scoped rollback: this domain goes off, its
                // neighbours keep the generation and marker they have.
                if let Err(withdraw) = withdraw_marker(&dir) {
                    withdraw.report("WKD");
                }
                continue;
            }
            Ok(false) => {}
            Err(e) => {
                report_once(
                    cfg,
                    store,
                    journal,
                    domain,
                    &at("read the WKD disable file", &dir.join("disabled"), e),
                )
                .await;
                continue;
            }
        }
        let outcome =
            match tokio::time::timeout(REBUILD_BUDGET, reconcile_group(cfg, store, record)).await {
                Ok(result) => result,
                Err(_) => Err(WkdError::ReconcileTimedOut {
                    domain: domain.clone(),
                    budget: REBUILD_BUDGET,
                }
                .into()),
            };
        match outcome {
            Ok(faults) => {
                if let Err(e) = write_marker(&dir) {
                    report_once(cfg, store, journal, domain, &e).await;
                }
                for error in faults {
                    report_once(cfg, store, journal, domain, &error).await;
                }
            }
            Err(e) => {
                // A domain that is not ready is off on its own; its neighbours
                // keep the generation and marker they already have.
                if let Err(withdraw) = withdraw_marker(&dir) {
                    withdraw.report("WKD");
                }
                report_once(cfg, store, journal, domain, &e).await;
            }
        }
    }
}

async fn group_records(store: &Store) -> Result<Vec<GroupRecord>, Error> {
    let mut records = Vec::new();
    for name in store.list("groups").await? {
        if name.starts_with('.') || name == DOMAIN || !wkd::valid_domain(&name) {
            continue;
        }
        let Some(record) = store.group(&name).await? else {
            continue;
        };
        if record.domain == name {
            records.push(record);
        }
    }
    Ok(records)
}

/// Remove a domain tree nothing names any more. A domain that is removed and
/// later re-added must not inherit its old generation or marker.
async fn prune_domains(
    cfg: &DrainConfig,
    store: &Store,
    records: &[GroupRecord],
) -> Result<(), Error> {
    let root = Path::new(&cfg.public_root).join("wkd");
    let entries = match fs::read_dir(&root) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(at("list the WKD domains", &root, e)),
    };
    let keep: HashSet<&str> = records
        .iter()
        .map(|record| record.domain.as_str())
        .collect();
    for entry in entries {
        let entry = entry.map_err(|e| at("read a WKD domain", &root, e))?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if name == DOMAIN || !wkd::valid_domain(name) || keep.contains(name) {
            continue;
        }
        if !entry
            .file_type()
            .map_err(|e| at("stat a WKD domain", &entry.path(), e))?
            .is_dir()
        {
            continue;
        }
        if store.group(name).await?.is_none() {
            let path = entry.path();
            fs::remove_dir_all(&path).map_err(|e| at("remove the stale WKD domain", &path, e))?;
        }
    }
    Ok(())
}

/// Everything a hosted domain needs before its answers may appear: the generated
/// apex block exists and listens on the loopback, and the advanced name has no
/// address record. One domain's failure never stops another.
async fn ready(cfg: &DrainConfig, domain: &str) -> Result<(), Error> {
    let path = Path::new(&cfg.group_conf_dir).join(format!("{domain}.conf"));
    let text = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(WkdError::VhostMissing {
                domain: domain.into(),
                path,
            }
            .into());
        }
        Err(e) => return Err(at("read the group vhost", &path, e)),
    };
    if !text
        .lines()
        .any(|line| line.trim() == "listen on 127.0.0.1 port 8080")
    {
        return Err(WkdError::VhostNotServing {
            domain: domain.into(),
            path,
        }
        .into());
    }
    for record_type in ["A", "AAAA"] {
        let name = format!("openpgpkey.{domain}");
        let out = Command::new(&cfg.resolver)
            .args(["+short", record_type, name.as_str(), "+time=2", "+tries=1"])
            .output()
            .await
            .map_err(|source| WkdError::ResolverFailed {
                domain: domain.into(),
                name: name.clone(),
                record_type,
                source,
            })?;
        if !out.status.success() {
            return Err(WkdError::ResolverRefused {
                domain: domain.into(),
                name,
                record_type,
                stderr: String::from_utf8_lossy(&out.stderr).trim().to_string(),
            }
            .into());
        }
        if !out.stdout.iter().all(u8::is_ascii_whitespace) {
            return Err(WkdError::AdvancedNameResolves {
                domain: domain.into(),
                name,
                record_type,
            }
            .into());
        }
    }
    Ok(())
}

/// Build one hosted domain's view from its applied group record and exact
/// routes. Every address that currently delivers into an eligible mailbox is
/// answered with that mailbox's key, but only when the key carries the address
/// itself.
async fn reconcile_group(
    cfg: &DrainConfig,
    store: &Store,
    record: &GroupRecord,
) -> Result<Vec<Error>, Error> {
    let domain = record.domain.as_str();
    ready(cfg, domain).await?;
    let sources = Sources {
        virtuals: PathBuf::from(&cfg.virtuals),
        keyring_dir: PathBuf::from(&cfg.keyring_dir),
    };
    let virtuals_before = stamp(&sources.virtuals)?;
    let routes = Table::at(&cfg.virtuals)
        .and_then(|table| table.exact_routes(domain))
        .map_err(|e| Error::context("read the applied group WKD addresses", e))?;
    let passwd_path = Path::new(&cfg.passwd);
    let passwd = fs::read_to_string(passwd_path).map_err(|e| at("read", passwd_path, e))?;
    let provisioned: HashSet<&str> = passwd
        .lines()
        .filter_map(|line| line.split_once(':').map(|(name, _)| name))
        .collect();
    let members: HashSet<&str> = record.accounts.iter().map(String::as_str).collect();

    let dir = wkd::directory(Path::new(&cfg.public_root), domain);
    fs::create_dir_all(&dir).map_err(|e| at("create the WKD domain", &dir, e))?;
    let active_path = dir.join("active");
    let previous = wkd::read_json::<Active>(&active_path)
        .ok()
        .filter(|active| wkd::valid_generation(&active.generation));
    prune(&dir, previous.as_ref())?;
    let generation = wkd::generation_id();
    let stage = dir.join(&generation);
    fs::create_dir(&stage).map_err(|e| at("create WKD generation", &stage, e))?;
    let mut faults = Vec::new();
    for (address, target) in &routes {
        let localpart = address
            .split_once('@')
            .map_or(address.as_str(), |(localpart, _)| localpart);
        let hash = wkd::hash(localpart);
        let Some(target) = target else {
            write_file(&stage.join(format!("{hash}.fault")), b"")?;
            faults.push(
                WkdError::AmbiguousRoute {
                    domain: domain.into(),
                    path: sources.virtuals.clone(),
                }
                .into(),
            );
            continue;
        };
        let mailbox = target.trim().split('+').next().unwrap_or_default();
        if !members.contains(mailbox) || !provisioned.contains(mailbox) {
            continue;
        }
        let Some(account) = store.account(mailbox).await? else {
            continue;
        };
        if account.username != mailbox {
            return Err(WkdError::AccountNameMismatch {
                directory: mailbox.into(),
                recorded: account.username,
            }
            .into());
        }
        if account.group.as_deref() != Some(domain) {
            continue;
        }
        let key = sources.key(mailbox);
        let instance = format!("{}/{}", record.created_at, account.created_at);
        let prepared = match tokio::time::timeout(
            KEY_BUDGET,
            prepare(cfg, &account, &key, address, &instance),
        )
        .await
        {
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
                faults.push(error);
            }
        }
    }
    for member in &record.accounts {
        let Some(account) = store.account(member).await? else {
            continue;
        };
        if account.group.as_deref() != Some(domain)
            || !provisioned.contains(account.username.as_str())
            || account.decision != "approve"
            || account.hold_until.is_some()
            || matches!(account.lifecycle(), AccountState::Held)
        {
            continue;
        }
        faults.extend(
            publish_refreshes(
                cfg,
                store,
                &account,
                &routes,
                Some(&record.created_at),
                &stage,
            )
            .await?,
        );
    }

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
            generation: generation.clone(),
            virtuals: virtuals_before,
            checked_until: OffsetDateTime::now_utc().unix_timestamp().max(0) as u64 + VIEW_LIFETIME,
        },
    )?;
    fs::rename(&pending, &active_path)
        .map_err(|e| at("activate the WKD generation", &active_path, e))?;
    sync_dir(&dir)?;
    Ok(faults)
}

fn write_marker(dir: &Path) -> Result<(), Error> {
    let path = dir.join("enabled");
    let write = || -> io::Result<()> {
        let file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o644)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)?;
        file.set_permissions(Permissions::from_mode(0o644))?;
        file.sync_all()
    };
    write().map_err(|e| at("write the WKD enable file", &path, e))
}

fn withdraw_marker(dir: &Path) -> Result<(), Error> {
    // A later enable must rebuild the view rather than serve the old pointer.
    remove_wkd_file(dir, "enabled")?;
    remove_wkd_file(dir, "active")
}

fn remove_wkd_file(dir: &Path, name: &str) -> Result<(), Error> {
    let path = dir.join(name);
    match fs::remove_file(&path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(at("withdraw", &path, e)),
        _ => Ok(()),
    }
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
                        domain: DOMAIN.to_string(),
                        path: sources.virtuals.clone(),
                    }
                    .into(),
                ));
                continue;
            }
            _ => continue,
        }
        let key = sources.key(&name);
        let prepared = match tokio::time::timeout(
            KEY_BUDGET,
            prepare(cfg, &account, &key, &address, &account.created_at),
        )
        .await
        {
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
                faults.push((name.clone(), error));
            }
        }
        faults.extend(
            publish_refreshes(cfg, store, &account, &virtuals, None, &stage)
                .await?
                .into_iter()
                .map(|error| (name.clone(), error)),
        );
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
            generation: generation.clone(),
            virtuals: virtuals_before,
            checked_until: OffsetDateTime::now_utc().unix_timestamp().max(0) as u64 + VIEW_LIFETIME,
        },
    )?;
    fs::rename(&pending, &active_path)
        .map_err(|e| at("activate the WKD generation", &active_path, e))?;
    sync_dir(dir)?;
    Ok(faults)
}

async fn read_refresh(store: &Store, username: &str) -> Result<Option<RefreshState>, Error> {
    let Some(text) = store.wkd_refresh_text(username).await? else {
        return Ok(None);
    };
    serde_json::from_str(&text).map(Some).map_err(|source| {
        WkdError::RefreshStateUnreadable {
            username: username.to_string(),
            source,
        }
        .into()
    })
}

async fn save_refresh(store: &Store, username: &str, state: &RefreshState) -> Result<(), Error> {
    let text =
        serde_json::to_string(state).map_err(|e| Error::context("encode WKD refresh state", e))?;
    store.write_wkd_refresh(username, &text).await?;
    Ok(())
}

/// Remember managed key and route changes even when a later intent in the
/// same drain pass restores the old delivery state.
pub(super) async fn retire_refreshes(store: &Store, username: &str, address: Option<&str>) {
    let result = async {
        let Some(mut state) = read_refresh(store, username).await? else {
            return Ok(());
        };
        let mut changed = false;
        let mut previous = std::mem::take(&mut state.previous);
        for batch in previous.iter_mut().chain(std::iter::once(&mut state)) {
            if !batch.retired
                && address.is_none_or(|address| batch.addresses.iter().any(|a| a == address))
            {
                batch.retired = true;
                changed = true;
            }
        }
        if changed {
            state.previous = previous;
            save_refresh(store, username, &state).await?;
        }
        Ok::<(), Error>(())
    }
    .await;
    if let Err(error) = result {
        error.report("retiring WKD refresh approval");
    }
}

async fn publish_refreshes(
    cfg: &DrainConfig,
    store: &Store,
    account: &Account,
    routes: &std::collections::HashMap<String, Option<String>>,
    group_instance: Option<&str>,
    stage: &Path,
) -> Result<Vec<Error>, Error> {
    let mut faults = Vec::new();
    let mut state = match read_refresh(store, &account.username).await {
        Ok(Some(state)) => state,
        Ok(None) => return Ok(faults),
        Err(error) => return Ok(vec![error]),
    };
    let key = Path::new(&cfg.keyring_dir).join(format!("{}.asc", account.username));
    let instance = group_instance
        .map(|group| format!("{group}/{}", account.created_at))
        .unwrap_or_else(|| account.created_at.clone());
    let mut changed = false;
    let mut previous = std::mem::take(&mut state.previous);
    let mut faulted = HashSet::new();
    'batch: for batch in previous.iter_mut().chain(std::iter::once(&mut state)) {
        if batch.retired {
            continue;
        }
        if batch.version != wkd::REFRESH_VERSION
            || !wkd::valid_generation(&batch.request)
            || batch.addresses.is_empty()
            || account.mail_key.as_deref() != Some(batch.primary.as_str())
            || account.created_at != batch.instance
            || group_instance != batch.group_instance.as_deref()
            || wkd::refresh_digest(batch.export.as_bytes()) != batch.digest
        {
            batch.retired = true;
            changed = true;
            faults.push(
                WkdError::RefreshStateStale {
                    username: account.username.clone(),
                }
                .into(),
            );
            continue;
        }
        let entries = match refresh_batch(cfg, account, &key, routes, &instance, batch).await {
            Ok(entries) => entries,
            Err(error) => {
                match &error {
                    Error::Wkd(WkdError::RefreshAddressUnbound { .. }) => {
                        batch.retired = true;
                        changed = true;
                    }
                    Error::Wkd(WkdError::RefreshIdentityIneligible { .. }) => (),
                    _ => {
                        // Defer faults until every independent batch has had a
                        // chance to verify that address.
                        faulted.extend(batch.addresses.iter().map(|address| {
                            let local = address
                                .split_once('@')
                                .map_or(address.as_str(), |(local, _)| local);
                            wkd::hash(local)
                        }));
                    }
                }
                faults.push(error);
                continue;
            }
        };
        if entries
            .iter()
            .any(|(hash, _, _)| stage.join(format!("{hash}.fault")).is_file())
        {
            continue;
        }
        let mut deadline = u64::MAX;
        for (hash, entry, _) in &entries {
            deadline = deadline.min(entry.expires_at.unwrap_or(u64::MAX));
            let record = stage.join(format!("{hash}.json"));
            if record.is_file() {
                let prior: Entry = wkd::read_json(&record)
                    .map_err(|e| at("read a prepared WKD answer", &record, e))?;
                if prior.source != entry.source {
                    faults.push(WkdError::SourceKeyChanged { path: key.clone() }.into());
                    continue 'batch;
                }
                deadline = deadline.min(prior.expires_at.unwrap_or(u64::MAX));
            }
        }
        for (hash, mut entry, bytes) in entries {
            let record = stage.join(format!("{hash}.json"));
            if !record.is_file() {
                entry.expires_at = (deadline != u64::MAX).then_some(deadline);
                write_file(&stage.join(format!("{hash}.pgp")), &bytes)?;
                write_json(&record, &entry)?;
            }
        }
        write_json(&stage.join(format!("{}.refresh", batch.request)), &deadline)?;
    }
    for hash in faulted {
        if !stage.join(format!("{hash}.json")).is_file()
            && !stage.join(format!("{hash}.fault")).is_file()
        {
            write_file(&stage.join(format!("{hash}.fault")), b"")?;
        }
    }
    if changed {
        state.previous = previous;
        save_refresh(store, &account.username, &state).await?;
    }
    Ok(faults)
}

/// Every address in the accepted batch, verified against the delivery key the
/// box holds now. Nothing is written unless all of them qualify: a batch that
/// loses one address activates none.
async fn refresh_batch(
    cfg: &DrainConfig,
    account: &Account,
    key_path: &Path,
    routes: &std::collections::HashMap<String, Option<String>>,
    instance: &str,
    state: &RefreshState,
) -> Result<Vec<(String, Entry, Vec<u8>)>, Error> {
    // Check all bindings before crypto, including when a different address's
    // key material would make the request unverifiable.
    for address in &state.addresses {
        let bound = routes
            .get(address)
            .and_then(|target| target.as_deref())
            .is_some_and(|target| {
                wkd::refresh_route(&account.username, account.group.as_deref(), address, target)
            });
        if !bound {
            return Err(WkdError::RefreshAddressUnbound {
                account: account.username.clone(),
                address: address.clone(),
            }
            .into());
        }
    }
    let file =
        wkd::open_regular(key_path).map_err(|e| at("open the WKD source key", key_path, e))?;
    let source = Stamp::from_metadata(
        &file
            .metadata()
            .map_err(|e| at("stat the WKD source key", key_path, e))?,
    )
    .map_err(|e| at("witness the WKD source key", key_path, e))?;
    let mut authority = String::new();
    file.take(MAX_KEY as u64 + 1)
        .read_to_string(&mut authority)
        .map_err(|e| at("read the WKD source key", key_path, e))?;
    if authority.len() > MAX_KEY {
        return Err(WkdError::SourceKeyTooLarge {
            path: key_path.into(),
            limit: MAX_KEY as u64,
        }
        .into());
    }
    let mut prepared = Vec::new();
    for address in &state.addresses {
        match pgp::refresh_certificate(&cfg.gpg, &authority, &state.export, &state.primary, address)
            .await
            .map_err(|e| Error::Core(kyriakon_control_core::Error::Mail(e)))?
        {
            Some((bytes, expires_at)) => {
                let hash = wkd::hash(
                    address
                        .split_once('@')
                        .map_or(address.as_str(), |(localpart, _)| localpart),
                );
                prepared.push((
                    hash,
                    Entry {
                        account: account.username.clone(),
                        instance: instance.to_string(),
                        source: source.clone(),
                        expires_at,
                        refresh: Some(state.request.clone()),
                    },
                    bytes,
                ));
            }
            None => {
                return Err(WkdError::RefreshIdentityIneligible {
                    account: account.username.clone(),
                    address: address.clone(),
                }
                .into())
            }
        }
    }
    if stamp(key_path)? != source {
        return Err(WkdError::SourceKeyChanged {
            path: key_path.into(),
        }
        .into());
    }
    Ok(prepared)
}

async fn prepare(
    cfg: &DrainConfig,
    account: &Account,
    path: &Path,
    address: &str,
    instance: &str,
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
            instance: instance.to_string(),
            source,
            expires_at,
            refresh: None,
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
    async fn wkd_refresh_restarts_the_same_intent_and_only_reports_the_active_batch() {
        use kyriakon_control_core::account::session;
        use kyriakon_control_core::intent::{Intent, MailKeyIntent};

        let fixture = Fixture(Path::new("/tmp").join(wkd::generation_id()));
        let root = &fixture.0;
        let domain = "parish.example";
        let username = "alice";
        let instance = "2026-10-01T09:00:00Z";
        let baseline = "alice@parish.example";
        let aliases = ["office@parish.example", "warden@parish.example"];
        let unrequested = "private@parish.example";
        let missing = "missing@parish.example";
        let mut cfg: DrainConfig =
            toml::from_str(include_str!("../../../../openbsd/etc/onboard/drain.toml")).unwrap();
        cfg.store_root = root.join("store").to_string_lossy().into_owned();
        cfg.public_root = root.join("www").to_string_lossy().into_owned();
        cfg.virtuals = root.join("virtuals").to_string_lossy().into_owned();
        cfg.passwd = root.join("passwd").to_string_lossy().into_owned();
        cfg.keyring_dir = root.join("keys").to_string_lossy().into_owned();
        cfg.group_conf_dir = root.join("httpd").to_string_lossy().into_owned();
        cfg.proof_dir = root.join("proofs").to_string_lossy().into_owned();
        cfg.gpg = "gpg".to_string();
        cfg.resolver = "/usr/bin/true".to_string();
        for path in [
            "store/wkd-refresh",
            "store/intents",
            "keys",
            "httpd",
            "proofs",
            "gpg",
        ] {
            fs::create_dir_all(root.join(path)).unwrap();
        }
        let home = root.join("gpg");
        fs::set_permissions(&home, Permissions::from_mode(0o700)).unwrap();
        let gpg = |args: &[&str]| {
            let output = std::process::Command::new("gpg")
                .args([
                    "--no-options",
                    "--batch",
                    "--pinentry-mode",
                    "loopback",
                    "--passphrase",
                    "",
                    "--homedir",
                ])
                .arg(&home)
                .args(args)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            String::from_utf8(output.stdout).unwrap()
        };
        gpg(&[
            "--quick-generate-key",
            baseline,
            "ed25519",
            "sign,cert",
            "0",
        ]);
        let fingerprint = pgp::fingerprint(&gpg(&["--armor", "--export"])).unwrap();
        gpg(&["--quick-add-key", &fingerprint, "cv25519", "encr", "0"]);
        let authority = gpg(&["--armor", "--export"]);
        let key_path = root.join("keys/alice.asc");
        fs::write(&key_path, &authority).unwrap();
        for uid in aliases.into_iter().chain([unrequested]) {
            gpg(&["--quick-add-uid", &fingerprint, uid]);
        }
        let export = gpg(&["--armor", "--export"]);
        write_group_account(root, username, domain, instance, &fingerprint);
        write_group(root, domain, &[username], instance);
        fs::write(
            root.join("httpd/parish.example.conf"),
            "listen on 127.0.0.1 port 8080\n",
        )
        .unwrap();
        fs::write(
            &cfg.passwd,
            "alice:*:1000:1000::/home/alice:/sbin/nologin\n",
        )
        .unwrap();
        let routes: String = [baseline, aliases[0], aliases[1], unrequested, missing]
            .into_iter()
            .map(|address| format!("{address}: alice\n"))
            .collect();
        fs::write(&cfg.virtuals, &routes).unwrap();
        let store = Store::new_for_test(&cfg.store_root);
        let journal = Journal::load(&store).await.unwrap();
        let group = store.group(domain).await.unwrap().unwrap();
        let root_web = Path::new(&cfg.public_root);
        let dir = wkd::directory(root_web, domain);
        let sources = Sources {
            virtuals: cfg.virtuals.as_str().into(),
            keyring_dir: cfg.keyring_dir.as_str().into(),
        };
        fs::create_dir_all(&dir).unwrap();
        write_marker(&dir).unwrap();
        let platform = wkd::directory(root_web, DOMAIN);
        fs::create_dir_all(&platform).unwrap();
        write_marker(&platform).unwrap();
        let active_payload = |local: &str| {
            let active: Active = wkd::read_json(&dir.join("active")).unwrap();
            fs::read(
                dir.join(active.generation)
                    .join(format!("{}.pgp", wkd::hash(local))),
            )
            .ok()
        };
        assert!(reconcile_group(&cfg, &store, &group)
            .await
            .unwrap()
            .is_empty());
        let original = active_payload("alice").unwrap();
        assert!(active_payload("office").is_none());
        assert!(active_payload("warden").is_none());

        let now = OffsetDateTime::now_utc();
        let proof = wkd::refresh_digest(b"fixture login proof");
        fs::write(
            Path::new(&cfg.proof_dir).join(&proof),
            json!({ "username": username, "expires": now.unix_timestamp() + 3600 }).to_string(),
        )
        .unwrap();
        let cookie = session::open(&store, username, &proof, now).await.unwrap();
        let session = session::id(&cookie).unwrap();
        let binding = wkd::refresh_digest(cookie.as_bytes());
        let make_challenge = |addresses: &[&str]| {
            let mut state = wkd::RefreshChallenge {
                version: wkd::REFRESH_VERSION,
                request: wkd::generation_id(),
                account: username.into(),
                session_binding: binding.clone(),
                group_instance: Some(instance.into()),
                instance: instance.into(),
                primary: fingerprint.clone(),
                addresses: addresses
                    .iter()
                    .map(|address| (*address).to_string())
                    .collect(),
                digest: wkd::refresh_digest(export.as_bytes()),
                routes_binding: Stamp::of(Path::new(&cfg.virtuals)).unwrap().binding(),
                expires: now.unix_timestamp() as u64 + 3600,
                export: export.clone(),
                payload: String::new(),
            };
            state.payload = state.signing_payload();
            state
        };
        let sign = |payload: &str| {
            let input = root.join("challenge.txt");
            fs::write(&input, payload).unwrap();
            gpg(&[
                "--armor",
                "--detach-sign",
                "--output",
                "-",
                input.to_str().unwrap(),
            ])
        };
        let intent = |request: &str, signature: String| {
            Intent::MailKey(MailKeyIntent {
                username: username.into(),
                session: session.into(),
                session_binding: binding.clone(),
                challenge: request.into(),
                signature: signature.trim().to_string(),
                action: "wkd-refresh".into(),
                ..Default::default()
            })
        };

        let invalid = make_challenge(&[missing, aliases[0]]);
        store
            .file_wkd_challenge(&invalid.request, &serde_json::to_vec(&invalid).unwrap())
            .await
            .unwrap();
        let id = intent(&invalid.request, sign(&invalid.payload))
            .file(&store)
            .await
            .unwrap();
        crate::one(&cfg, &store, &journal, b"", &format!("{id}.json"))
            .await
            .unwrap();
        let result = store.wkd_result(&id).await.unwrap().unwrap();
        assert!(
            matches!(result.outcome, wkd::RefreshOutcome::Refused(reason) if reason.contains(missing))
        );
        assert!(store.wkd_refresh_text(username).await.unwrap().is_none());

        let batch = make_challenge(&[baseline, aliases[0], aliases[1]]);
        store
            .file_wkd_challenge(&batch.request, &serde_json::to_vec(&batch).unwrap())
            .await
            .unwrap();
        let id = intent(&batch.request, sign(&fingerprint))
            .file(&store)
            .await
            .unwrap();
        crate::one(&cfg, &store, &journal, b"", &format!("{id}.json"))
            .await
            .unwrap();
        let result = store.wkd_result(&id).await.unwrap().unwrap();
        assert!(
            matches!(result.outcome, wkd::RefreshOutcome::Refused(reason) if reason.contains("signature does not verify"))
        );
        let submission = intent(&batch.request, sign(&batch.payload));
        let id = submission.file(&store).await.unwrap();
        let file = format!("{id}.json");
        let result_path = root.join(format!("store/wkd-refresh/{id}.result"));
        fs::create_dir(&result_path).unwrap();
        assert!(crate::one(&cfg, &store, &journal, b"", &file)
            .await
            .is_err());
        let accepted = store.wkd_refresh_text(username).await.unwrap().unwrap();
        let saved: RefreshState = serde_json::from_str(&accepted).unwrap();
        let identities = gpg_list_in_fixture(&home, root, saved.export.as_bytes());
        assert!(
            identities.contains(aliases[0]) && identities.contains(aliases[1]),
            "{identities}"
        );
        assert!(!identities.contains(unrequested), "{identities}");
        assert!(!journal.has(&id, "applied"));
        assert!(store.wkd_challenge(&batch.request).await.unwrap().is_some());

        // A second filing of the same signature cannot claim interrupted work.
        let replay = submission.file(&store).await.unwrap();
        crate::one(&cfg, &store, &journal, b"", &format!("{replay}.json"))
            .await
            .unwrap();
        assert!(journal.has(&replay, "refused"));
        fs::remove_dir(&result_path).unwrap();
        let rejoined = session::open(&store, username, &proof, now).await.unwrap();
        crate::one(&cfg, &store, &journal, b"", &file)
            .await
            .unwrap();
        assert!(journal.has(&id, "applied"));
        assert!(store.intent_text(&file).await.unwrap().is_none());
        assert_eq!(
            store.wkd_refresh_text(username).await.unwrap().unwrap(),
            accepted
        );
        assert!(matches!(
            store.wkd_result(&id).await.unwrap().unwrap().outcome,
            wkd::RefreshOutcome::Accepted { .. }
        ));
        assert!(store.wkd_challenge(&batch.request).await.unwrap().is_none());
        let served = || {
            wkd::refresh_served(
                root_web,
                &sources,
                domain,
                username,
                &batch.request,
                &batch.addresses,
            )
        };
        assert!(!served());
        fs::remove_file(dir.join("active")).unwrap();
        fs::create_dir(dir.join("active")).unwrap();
        assert!(reconcile_group(&cfg, &store, &group).await.is_err());
        assert!(
            !served(),
            "files from the interrupted generation are not live"
        );
        fs::remove_dir(dir.join("active")).unwrap();
        assert!(reconcile_group(&cfg, &store, &group)
            .await
            .unwrap()
            .is_empty());
        assert!(served());
        let disabled = dir.join("disabled");
        fs::write(&disabled, []).unwrap();
        assert!(!served(), "a scoped disable hides an already active batch");
        fs::remove_file(&disabled).unwrap();
        assert!(served());
        fs::remove_file(platform.join("enabled")).unwrap();
        assert!(!served(), "a global disable hides an already active batch");
        write_marker(&platform).unwrap();
        assert!(served());
        assert_eq!(
            active_payload("alice").unwrap(),
            original,
            "the baseline stays byte-for-byte intact"
        );
        for (local, address) in [("office", aliases[0]), ("warden", aliases[1])] {
            let answer = active_payload(local).unwrap();
            let uid = gpg_list_in_fixture(&home, root, &answer);
            assert!(uid.contains(address), "{uid}");
            assert!(!uid.contains(unrequested), "{uid}");
            let other = if local == "office" {
                aliases[1]
            } else {
                aliases[0]
            };
            assert!(!uid.contains(other), "{uid}");
        }
        assert!(active_payload("private").is_none());
        assert_eq!(fs::read_to_string(&key_path).unwrap(), authority);

        fs::write(
            &cfg.virtuals,
            routes.replace("warden@parish.example: alice", "warden@parish.example: bob"),
        )
        .unwrap();
        assert!(!served(), "the live source changed before reconciliation");
        let faults = reconcile_group(&cfg, &store, &group).await.unwrap();
        assert!(matches!(
            faults.as_slice(),
            [Error::Wkd(WkdError::RefreshAddressUnbound { .. })]
        ));
        assert_eq!(active_payload("alice").unwrap(), original);
        assert!(active_payload("office").is_none());
        assert!(active_payload("warden").is_none());
        assert!(!served());
        fs::write(&cfg.virtuals, routes).unwrap();
        reconcile_group(&cfg, &store, &group).await.unwrap();
        assert!(
            !served(),
            "restoring a removed route does not revive old authority"
        );

        let mut rotated = make_challenge(&aliases);
        rotated.session_binding = wkd::refresh_digest(rejoined.as_bytes());
        rotated.payload = rotated.signing_payload();
        store
            .file_wkd_challenge(&rotated.request, &serde_json::to_vec(&rotated).unwrap())
            .await
            .unwrap();
        let Intent::MailKey(mut filed) = intent(&rotated.request, sign(&rotated.payload)) else {
            unreachable!()
        };
        filed.session_binding = rotated.session_binding.clone();
        let id = Intent::MailKey(filed).file(&store).await.unwrap();
        crate::one(&cfg, &store, &journal, b"", &format!("{id}.json"))
            .await
            .unwrap();
        assert!(journal.has(&id, "applied"));

        let replacement = group_key(root, &[baseline]);
        let next_primary = pgp::fingerprint(&replacement).unwrap();
        fs::write(&key_path, replacement).unwrap();
        write_group_account(root, username, domain, instance, &next_primary);
        reconcile_group(&cfg, &store, &group).await.unwrap();
        let new_baseline = active_payload("alice").unwrap();
        assert!(gpg_list_in_fixture(&home, root, &new_baseline).contains(&next_primary));
        assert!(active_payload("office").is_none());
        assert!(active_payload("warden").is_none());
        assert!(!wkd::refresh_served(
            root_web,
            &sources,
            domain,
            username,
            &rotated.request,
            &rotated.addresses
        ));
        let _ = std::process::Command::new("gpgconf")
            .arg("--homedir")
            .arg(&home)
            .args(["--kill", "gpg-agent"])
            .output();
    }

    fn gpg_list_in_fixture(home: &Path, root: &Path, key: &[u8]) -> String {
        let path = root.join("answer.pgp");
        fs::write(&path, key).unwrap();
        let output = std::process::Command::new("gpg")
            .arg("--homedir")
            .arg(home)
            .args(["--no-options", "--batch", "--with-colons", "--show-keys"])
            .arg(&path)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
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

        let dir = wkd::directory(Path::new(&cfg.public_root), DOMAIN);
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

    fn group_key(dir: &Path, uids: &[&str]) -> String {
        let home = dir.join(format!("gnupg-{}", wkd::generation_id()));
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
        run(&["--quick-generate-key", uids[0], "rsa2048", "encr", "0"]);
        for uid in &uids[1..] {
            run(&["--quick-add-uid", uids[0], uid]);
        }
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

    fn write_group_account(root: &Path, name: &str, group: &str, created: &str, mail_key: &str) {
        let path = root.join(format!("store/accounts/{name}/account.json"));
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(
            &path,
            serde_json::to_vec(&json!({
                "version": 1, "username": name, "state": "active",
                "decision": "approve", "decided_at": "2026-10-01T09:00:00Z",
                "rail": "no_charge", "no_charge": true, "created_at": created,
                "group": group, "mail_key": mail_key
            }))
            .unwrap(),
        )
        .unwrap();
    }

    fn write_group(root: &Path, domain: &str, accounts: &[&str], created: &str) {
        let path = root.join(format!("store/groups/{domain}/group.json"));
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(
            &path,
            serde_json::to_vec(&GroupRecord {
                version: 1,
                domain: domain.to_string(),
                name: "Parish".to_string(),
                kind: "community".to_string(),
                payment: kyriakon_control_core::store::GroupPayment {
                    rail: "no_charge".to_string(),
                    no_charge: true,
                    paid_until: None,
                    ..Default::default()
                },
                accounts: accounts.iter().map(|a| a.to_string()).collect(),
                site_owner: accounts.first().unwrap_or(&"parish-office").to_string(),
                space_used: None,
                grace_until: None,
                created_at: created.to_string(),
            })
            .unwrap(),
        )
        .unwrap();
    }

    #[tokio::test]
    async fn wkd_publishes_group_domains_only_when_ready() {
        let fixture =
            Fixture(Path::new("/tmp").join(format!("kyriakon-wg-{}", wkd::generation_id())));
        let root = &fixture.0;
        let mut cfg: DrainConfig =
            toml::from_str(include_str!("../../../../openbsd/etc/onboard/drain.toml")).unwrap();
        cfg.store_root = root.join("store").to_string_lossy().into_owned();
        cfg.public_root = root.join("www").to_string_lossy().into_owned();
        cfg.virtuals = root.join("virtuals").to_string_lossy().into_owned();
        cfg.passwd = root.join("passwd").to_string_lossy().into_owned();
        cfg.keyring_dir = root.join("keys").to_string_lossy().into_owned();
        cfg.group_conf_dir = root.join("httpd").to_string_lossy().into_owned();
        cfg.gpg = "gpg".to_string();
        fs::create_dir(root).unwrap();
        fs::set_permissions(root, Permissions::from_mode(0o700)).unwrap();
        fs::create_dir(root.join("httpd")).unwrap();
        fs::create_dir(root.join("keys")).unwrap();
        let enqueuer = root.join("sendmail");
        fs::write(&enqueuer, "#!/bin/sh\ncat >/dev/null\n").unwrap();
        fs::set_permissions(&enqueuer, Permissions::from_mode(0o700)).unwrap();
        cfg.sendmail = enqueuer.to_string_lossy().into_owned();
        cfg.reviewer = "operator@example.invalid".to_string();

        let resolver = root.join("resolver");
        fs::write(
            &resolver,
            "#!/bin/sh\n\
             if [ \"$2\" = A ] && [ \"$3\" = openpgpkey.behind.example ]; then echo 192.0.2.7; fi\n\
             exit 0\n",
        )
        .unwrap();
        fs::set_permissions(&resolver, Permissions::from_mode(0o700)).unwrap();
        cfg.resolver = resolver.to_string_lossy().into_owned();

        let parish_key = group_key(root, &["secretary@parish.example", "office@parish.example"]);
        let other_key = group_key(root, &["secretary@other.example"]);
        let backup_key = group_key(root, &["secretary@parish.example"]);
        for (name, key) in [
            ("parish-office", &parish_key),
            ("parish-backup", &backup_key),
            ("other-office", &other_key),
        ] {
            fs::write(root.join(format!("keys/{name}.asc")), key).unwrap();
        }
        let parish_fingerprint = pgp::fingerprint(&parish_key).unwrap();
        let other_fingerprint = pgp::fingerprint(&other_key).unwrap();
        let backup_fingerprint = pgp::fingerprint(&backup_key).unwrap();
        write_group_account(
            root,
            "parish-office",
            "parish.example",
            "2026-10-01T09:00:00Z",
            &parish_fingerprint,
        );
        write_group_account(
            root,
            "parish-backup",
            "parish.example",
            "2026-10-02T09:00:00Z",
            &backup_fingerprint,
        );
        write_group_account(
            root,
            "other-office",
            "other.example",
            "2026-10-03T09:00:00Z",
            &other_fingerprint,
        );
        fs::write(
            &cfg.passwd,
            "parish-office:*:1000:1000::/home/parish-office:/sbin/nologin\n\
             parish-backup:*:1001:1001::/home/parish-backup:/sbin/nologin\n\
             other-office:*:1002:1002::/home/other-office:/sbin/nologin\n",
        )
        .unwrap();
        fs::write(
            &cfg.virtuals,
            "secretary@parish.example: parish-office\n\
             office@parish.example: parish-office\n\
             aliasless@parish.example: parish-office\n\
             secretary@other.example: other-office\n",
        )
        .unwrap();
        fs::create_dir(root.join("www")).unwrap();
        for domain in ["parish.example", "other.example", "behind.example"] {
            fs::write(
                root.join(format!("httpd/{domain}.conf")),
                format!(
                    "server \"{domain}\" {{\n\tlisten on 127.0.0.1 port 8080\n\t\
                     location \"/*\" {{\n\t\tfastcgi socket \"/run/onboard-static-httpd/static.sock\"\n\t}}\n}}\n"
                ),
            )
            .unwrap();
        }
        fs::write(
            root.join("httpd/tls.example.conf"),
            "server \"tls.example\" {\n\tlisten on * port 80\n}\n",
        )
        .unwrap();
        let store = Store::new_for_test(&cfg.store_root);
        write_group(
            root,
            "parish.example",
            &["parish-office", "parish-backup"],
            "2026-10-01T09:00:00Z",
        );
        write_group(
            root,
            "other.example",
            &["other-office"],
            "2026-10-03T09:00:00Z",
        );
        write_group(root, "behind.example", &[], "2026-10-04T09:00:00Z");
        write_group(root, "tls.example", &[], "2026-10-05T09:00:00Z");
        let journal = Journal::load(&store).await.unwrap();
        // The release switch: hosted domains publish only while it is on.
        let platform = wkd::directory(Path::new(&cfg.public_root), DOMAIN);
        fs::create_dir_all(&platform).unwrap();
        fs::write(platform.join("enabled"), []).unwrap();

        let dir = |domain: &str| wkd::directory(Path::new(&cfg.public_root), domain);
        let view = |domain: &str, localpart: &str| {
            let active: Active = wkd::read_json(&dir(domain).join("active")).unwrap();
            let generation = dir(domain).join(active.generation);
            let hash = wkd::hash(localpart);
            (
                generation.join(format!("{hash}.pgp")),
                generation.join(format!("{hash}.json")),
                generation.join(format!("{hash}.fault")),
            )
        };

        publish(&cfg, &store, &journal).await;

        assert!(wkd::enabled(&dir("parish.example")).unwrap());
        assert!(wkd::enabled(&dir("other.example")).unwrap());
        assert!(
            !wkd::enabled(&dir("behind.example")).unwrap(),
            "an advanced name with an address keeps the domain off"
        );
        assert!(
            !wkd::enabled(&dir("tls.example")).unwrap(),
            "a vhost without the loopback listener keeps the domain off"
        );
        let (parish_body, parish_meta, _) = view("parish.example", "secretary");
        let (other_body, other_meta, _) = view("other.example", "secretary");
        assert_ne!(
            fs::read(&parish_body).unwrap(),
            fs::read(&other_body).unwrap(),
            "the same localpart in two domains is two answers"
        );
        let parish: Entry = wkd::read_json(&parish_meta).unwrap();
        assert_eq!(parish.instance, "2026-10-01T09:00:00Z/2026-10-01T09:00:00Z");
        assert_eq!(parish.account, "parish-office");
        let other: Entry = wkd::read_json(&other_meta).unwrap();
        assert_eq!(other.instance, "2026-10-03T09:00:00Z/2026-10-03T09:00:00Z");
        let (alias_body, alias_meta, _) = view("parish.example", "office");
        let alias: Entry = wkd::read_json(&alias_meta).unwrap();
        assert_eq!(alias.account, "parish-office");
        assert!(
            alias_body.exists() && !fs::read(&alias_body).unwrap().is_empty(),
            "an approved alias with its own UID is served"
        );
        let (aliasless_body, aliasless_meta, aliasless_fault) = view("parish.example", "aliasless");
        assert!(
            !aliasless_body.exists() && !aliasless_meta.exists() && !aliasless_fault.exists(),
            "an alias the key does not name is a miss, not a fault"
        );
        let log = fs::read_to_string(root.join("store/journal.jsonl")).unwrap();
        assert!(
            log.contains(
                "WKD for behind.example is off because openpgpkey.behind.example has an A record"
            ),
            "{log}"
        );
        assert!(
            log.contains("WKD for tls.example is off because")
                && log.contains("does not listen on the loopback"),
            "{log}"
        );

        let apex_disable = platform.join("disabled");
        assert!(platform.join("active").is_file());
        fs::write(&apex_disable, []).unwrap();
        publish(&cfg, &store, &journal).await;
        assert!(!platform.join("active").exists());
        assert!(wkd::enabled(&platform).unwrap());
        assert!(wkd::enabled(&dir("other.example")).unwrap());
        fs::remove_file(apex_disable).unwrap();

        let parish_disable = dir("parish.example").join("disabled");
        fs::write(&parish_disable, []).unwrap();
        publish(&cfg, &store, &journal).await;
        assert!(!wkd::enabled(&dir("parish.example")).unwrap());
        assert!(!dir("parish.example").join("active").exists());
        assert!(wkd::enabled(&dir("other.example")).unwrap());
        fs::remove_file(parish_disable).unwrap();

        // A removed mailbox loses every route that delivered to it, and a
        // reassigned one is answered by its new mailbox's key.
        write_group(
            root,
            "parish.example",
            &["parish-backup"],
            "2026-10-01T09:00:00Z",
        );
        publish(&cfg, &store, &journal).await;
        assert!(
            !view("parish.example", "secretary").0.exists()
                && !view("parish.example", "office").0.exists(),
            "a mailbox no longer in the record is not served"
        );
        fs::write(
            &cfg.virtuals,
            "secretary@parish.example: parish-backup\n\
             other@parish.example: parish-backup\n\
             secretary@other.example: other-office\n",
        )
        .unwrap();
        write_group(
            root,
            "parish.example",
            &["parish-office", "parish-backup"],
            "2026-10-01T09:00:00Z",
        );
        publish(&cfg, &store, &journal).await;
        let (backup_body, backup_meta, _) = view("parish.example", "secretary");
        let reassigned: Entry = wkd::read_json(&backup_meta).unwrap();
        assert_eq!(reassigned.account, "parish-backup");
        assert_ne!(
            fs::read(&backup_body).unwrap(),
            fs::read(view("other.example", "secretary").0).unwrap(),
            "the reassigned route serves its own mailbox key"
        );

        // The group instance is part of the identity: a re-created record is a
        // new answer even for the same account name.
        write_group(
            root,
            "parish.example",
            &["parish-office", "parish-backup"],
            "2026-11-01T09:00:00Z",
        );
        publish(&cfg, &store, &journal).await;
        let (_, changed_meta, _) = view("parish.example", "secretary");
        let changed: Entry = wkd::read_json(&changed_meta).unwrap();
        assert_eq!(
            changed.instance,
            "2026-11-01T09:00:00Z/2026-10-02T09:00:00Z"
        );
        assert_ne!(changed.instance, reassigned.instance);

        // Removed and re-added: the old tree, generation and marker are gone
        // before the new record can be served.
        store
            .remove("groups/parish.example", "group.json")
            .await
            .unwrap();
        publish(&cfg, &store, &journal).await;
        assert!(
            !dir("parish.example").exists(),
            "a domain with no group record leaves no WKD tree"
        );
        assert!(wkd::enabled(&dir("other.example")).unwrap());
        write_group(
            root,
            "parish.example",
            &["parish-office", "parish-backup"],
            "2026-12-01T09:00:00Z",
        );
        publish(&cfg, &store, &journal).await;
        assert!(wkd::enabled(&dir("parish.example")).unwrap());
        let (_, readded_meta, _) = view("parish.example", "secretary");
        let readded: Entry = wkd::read_json(&readded_meta).unwrap();
        assert_eq!(
            readded.instance,
            "2026-12-01T09:00:00Z/2026-10-02T09:00:00Z"
        );
        assert_ne!(readded.instance, changed.instance);

        // A duplicated exact route is a fault for that answer, and the other
        // domain keeps serving.
        fs::write(
            &cfg.virtuals,
            "secretary@other.example: other-office\n\
             secretary@other.example: other-office\n",
        )
        .unwrap();
        publish(&cfg, &store, &journal).await;
        assert!(
            view("other.example", "secretary").2.exists(),
            "an ambiguous group route is a fault"
        );
        let log = fs::read_to_string(root.join("store/journal.jsonl")).unwrap();
        assert!(log.contains("no unique target for other.example"));
    }
}
