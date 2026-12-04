//! Time passing: payment windows and their sweeps, the lapse and grace
//! notices, the account page's verbs, key rotations, and the daily sweeps over
//! DNS, quota, renewals, exports and purges.
//!
//! A sweep reports one unreadable record and goes on to the next; an intent's
//! body returns a [`Settlement`](super::Settlement) and the seam journals it.

use super::boxrun::{
    cancel_stripe_if_active, outside_address, publish_mail_keys, resume_stripe_if_stopped,
    run_script, run_script_with_stdin, write_public_key,
};
use super::groups::{
    account_on_box, application_token, close_group_tokens, delivering_addresses, group_addresses,
    group_record, hold_name, remove_addresses, remove_group_record, remove_senders_for_domain,
    take_group_down,
};
use super::payments::{resolve_payment, token_join};
use super::Error as Transitions;
use super::{due, report_failure, write_journal, Settlement};
use kyriakon_control_core::account::state::{AccountState, Standing, WindowState};
use kyriakon_control_core::account::{dns, export, session};
use kyriakon_control_core::config::DrainConfig;
use kyriakon_control_core::flow::validate;
use kyriakon_control_core::intent::{
    CancelCloseIntent, CancelRenewalIntent, ChangePasswordIntent, CloseIntent, ExportIntent,
    MailKeyIntent, OutsideAddressIntent, PasswordIntent, ServingIntent, TestMailIntent,
    UploadKeyIntent, WindowExtendIntent,
};
use kyriakon_control_core::mail::bounce;
use kyriakon_control_core::mail::notice;
use kyriakon_control_core::payments::ledger::Ledger;
use kyriakon_control_core::payments::rails::rail_instructions;
use kyriakon_control_core::payments::target::PaymentTarget;
use kyriakon_control_core::store::journal::Journal;
use kyriakon_control_core::store::{
    self, Account, ApplicationRef, GroupAddress, GroupRecord, PasswordLink, Payment, Record,
    RotationEvent, RotationNotice, Store, UploadKey, Window,
};
use kyriakon_control_core::util;
use kyriakon_control_core::wkd;
use serde_json::json;
use serde_json::Value;
use std::collections::HashSet;
use std::io::Read;
use time::format_description::well_known::Rfc3339;
use time::Duration;
use time::OffsetDateTime;
use tokio::process::Command;

mod error;
pub use self::error::Error;

/// The address a body's approval notice goes to. A body has no account of the
/// applicant's own, so the fallback is the address the group's table gives the
/// site owner, never the person path's `username@kyriakon.net` or a localpart
/// invented from the login: neither is a route the drain makes.
pub(super) fn group_recipient(
    record: &Record,
    addresses: &[GroupAddress],
    site_owner: &str,
    domain: &str,
) -> Result<String, Transitions> {
    if let Some(to) = outside_address(record)? {
        return Ok(to);
    }
    addresses
        .iter()
        .find(|address| address.own && address.mailbox == site_owner)
        .or_else(|| {
            addresses
                .iter()
                .find(|address| address.mailbox == site_owner)
        })
        .map(|address| format!("{}@{domain}", address.address))
        .ok_or_else(|| {
            Transitions::Lifecycle(Error::NoRoute {
                owner: site_owner.to_string(),
                domain: domain.to_string(),
            })
        })
}

/// The site owner's mailbox on the body's own domain. Unlike the person path's
/// `username@kyriakon.net`, the drain makes this address for a body, so it is
/// where a group's notices reach the site owner when they gave no other.
fn group_mailbox(group: &GroupRecord) -> String {
    format!("{}@{}", group.site_owner, group.domain)
}

/// One record a sweep could not read: report it through the drain's own failure
/// path and go on to the next record. `due` backs the report off, so a record
/// left damaged does not write a journal line every minute, and
/// [`report_failure`] mails one copy per distinct message.
pub(super) async fn report_record(
    cfg: &DrainConfig,
    store: &Store,
    journal: &Journal,
    kind: &str,
    name: &str,
    error: &Transitions,
) {
    let id = format!("{kind}:{name}");
    if !due(journal, &id, OffsetDateTime::now_utc()) {
        return;
    }
    report_failure(cfg, store, journal, &id, "record", error).await;
}

/// One account a sweep is about, or `None` when it is gone. A record that cannot
/// be read is reported and skipped, so one damaged account cannot stop another
/// account's lapse, deletion, rotation or notice.
async fn sweep_account(
    cfg: &DrainConfig,
    store: &Store,
    journal: &Journal,
    username: &str,
) -> Option<Account> {
    match store.account(username).await {
        Ok(account) => account,
        Err(e) => {
            report_record(
                cfg,
                store,
                journal,
                "account",
                username,
                &Transitions::from(e),
            )
            .await;
            None
        }
    }
}

/// One group a sweep is about, with the same rule as [`sweep_account`].
async fn sweep_group(
    cfg: &DrainConfig,
    store: &Store,
    journal: &Journal,
    domain: &str,
) -> Option<GroupRecord> {
    match group_record(store, domain).await {
        Ok(group) => group,
        Err(e) => {
            report_record(cfg, store, journal, "group", domain, &e).await;
            None
        }
    }
}

/// One filed application a sweep is about, with the same rule as
/// [`sweep_account`].
async fn sweep_application(
    cfg: &DrainConfig,
    store: &Store,
    journal: &Journal,
    token: &str,
) -> Option<Record> {
    match store.application(token).await {
        Ok(record) => record,
        Err(e) => {
            report_record(
                cfg,
                store,
                journal,
                "application",
                token,
                &Transitions::from(e),
            )
            .await;
            None
        }
    }
}

/// Issue a fresh one-time password link for `username`: a new token, the
/// seven-day window, and the state written onto the mailbox's own record. A new
/// mailbox gets its first link where its account is written; this is the reissue
/// path, so a mailbox has one live link at a time and issuing another replaces
/// the one before it. The account record is the authority for the link; the
/// application copy an individual approval also writes is only what the status
/// page renders.
///
/// An unknown account is refused: a typo in the console must not mint a link for
/// a name the platform never made.
pub async fn issue_password_link(
    cfg: &DrainConfig,
    store: &Store,
    username: &str,
    key: &[u8],
) -> Result<String, Transitions> {
    let link = PasswordLink::fresh().await?;
    let url = kyriakon_control_core::account::sign::password_link(
        &cfg.base_url,
        key,
        &link.token,
        username,
        &link.until,
    )?;
    // The status page renders the application copy, not the account. A reset
    // replaces the link, so clear the page's copy before the account changes: a
    // failure here leaves the old link live and the retry safe, where the reverse
    // order could consume the old link without delivering the new one.
    clear_status_link(store, username).await?;
    store
        .update_account(username, |current| {
            let Some(account) = current.as_mut() else {
                return Err(Transitions::Lifecycle(Error::NoAccount {
                    username: username.to_string(),
                }));
            };
            account.password_link = Some(link);
            Ok(())
        })
        .await?;
    Ok(url)
}

/// Clear the status page's copy of an application's password link, when the copy
/// belongs to this account. A group mailbox stores the body's application copy,
/// whose username is the applicant and not the mailbox, so it is left alone.
async fn clear_status_link(store: &Store, username: &str) -> Result<(), Transitions> {
    let Some(copy) = store.account_application_text(username).await? else {
        return Ok(());
    };
    let Ok(copy) = serde_json::from_str::<Value>(&copy) else {
        return Ok(());
    };
    let Some(token) = copy.get("status_token").and_then(Value::as_str) else {
        return Ok(());
    };
    let Some(text) = store.filed_application_text(token).await? else {
        return Ok(());
    };
    let mut record: Value = serde_json::from_str(&text)
        .map_err(|e| Transitions::context("the application record does not parse", e))?;
    if record.get("username").and_then(Value::as_str) != Some(username) {
        return Ok(());
    }
    if record.get("password_link").is_none_or(Value::is_null) {
        return Ok(());
    }
    record["password_link"] = Value::Null;
    let bytes = serde_json::to_vec_pretty(&record).map_err(|source| Transitions::Json {
        context: "encode the application record",
        source,
    })?;
    store
        .write_filed_application(token, &bytes)
        .await
        .map_err(Transitions::from)
}

/// Apply a password set through a one-time link.
///
/// The link's signature, its date, the plaintext's validation and the one-use
/// replay checks are the seam's: `verify` refuses a submission that
/// cannot prove itself before this runs. What is left is the half the handler
/// cannot do at all: the plaintext is hashed here and nowhere else, the hash is
/// checked to be one this build made, and the mailbox's own record must still
/// hold the token. Applying it spends the link in `spent/`, root's own
/// directory, so a replay is refused even if the handler restores the record's
/// field, and it closes the account's page sessions as a password change does.
///
/// The remaining limit: a compromised handler chooses the plaintext it submits,
/// so it can still set a password it knows. It can no longer install a chosen
/// hash without a matching plaintext, which is the difference between a password
/// the member can reset and a login the member can never enter.
pub async fn set_password(
    cfg: &DrainConfig,
    store: &Store,
    intent: PasswordIntent,
    file: &str,
    value: &Value,
) -> Result<Settlement, Transitions> {
    let token = intent
        .application
        .status_token
        .as_deref()
        .ok_or_else(|| Transitions::Lifecycle(Error::PasswordNoStatusToken))?;
    let username = intent.application.username.as_str();
    // A link's single use is recorded in `spent/`, root's own directory, because
    // the application record is the handler's to rewrite. Checked before the
    // record's own field, so a handler that restores `password_link` cannot
    // revive a link that has already installed a password. A marker that cannot
    // be read fails the pass instead of reading as unspent: the retry is safe
    // and a replay would not be.
    let spent = format!("{token}.json");
    if store.spent_link(token).await?.is_some() {
        return Ok(password_refusal(store, file, value, "the link has already been used").await);
    }
    let mut plain = intent.password;
    let hash = match kyriakon_control_core::account::password::make(&plain) {
        Ok(hash) if kyriakon_control_core::account::password::is_hash(&hash) => hash,
        Ok(_) => {
            return Ok(password_refusal(store, file, value, "the password did not hash").await);
        }
        Err(e) => return Ok(password_refusal(store, file, value, e).await),
    };
    // Overwrite the plaintext in place now it has been hashed; zero bytes are
    // still valid UTF-8, which is what `as_mut_vec` requires. The intent file
    // still holds a copy until the remove below, which is why that remove is the
    // pass's last act and runs on the success path only.
    unsafe { plain.as_mut_vec().fill(0) };

    // The application copy is read only for the binding this link has always
    // had: a link issued for one account cannot be relabelled onto another by a
    // handler that rewrites the record. A group mailbox's link has no
    // application record at all, and the account is what authorizes it.
    let mut app_record: Option<Value> = match store.filed_application_text(token).await? {
        Some(text) => Some(
            serde_json::from_str(&text)
                .map_err(|e| Transitions::context("the application record does not parse", e))?,
        ),
        None => None,
    };
    if let Some(record) = &app_record {
        if record.get("username").and_then(Value::as_str) != Some(username) {
            return Ok(
                password_refusal(store, file, value, "the intent names another account").await,
            );
        }
    }

    let Some(account) = store.account(username).await? else {
        return Ok(
            password_refusal(store, file, value, format!("no account for {username}")).await,
        );
    };
    // The mailbox's own record holds one live link. A record written by the
    // release before this field existed has none on the account and the link
    // only in the application copy, so that link answers for its own name; an
    // account that carries a link refuses every other token, which is what makes
    // a reset replace the link it supersedes.
    let authorized = match &account.password_link {
        Some(link) => link.token == token,
        None => app_record
            .as_ref()
            .is_some_and(|record| record.get("password_link").is_some_and(|v| !v.is_null())),
    };
    if !authorized {
        return Ok(password_refusal(store, file, value, "the link has already been used").await);
    }

    // Spend the link before the password is installed: a crash between the two
    // must not leave a link that can install a second time, and this marker is
    // what the replay check above reads. It carries no secret, only the account
    // and the moment, because the password was hashed above.
    let marker = json!({"username": username, "spent_at": util::filed_at()});
    let marker = serde_json::to_vec_pretty(&marker).map_err(|source| Transitions::Json {
        context: "encode the spent link",
        source,
    })?;
    store.ensure_dir("spent").await?;
    store.write_record("spent", &spent, &marker).await?;

    let finished = async {
        let line = format!("{hash}\n");
        run_script_with_stdin(cfg, "set-mail-password.sh", &[username], line.as_bytes()).await?;

        // One use: the mailbox keeps no link, so the page stops answering. Only
        // this link is cleared: a reset between the check above and this write
        // has replaced it with one that is still live.
        store
            .update_account(username, |current| {
                if let Some(account) = current.as_mut() {
                    if account
                        .password_link
                        .as_ref()
                        .is_some_and(|link| link.token == token)
                    {
                        account.password_link = None;
                    }
                }
                Ok::<(), Transitions>(())
            })
            .await?;

        // Clear the status page's copy too, when this token is the link that page
        // carries. A reset's token has no application record, so it is left alone.
        if let Some(record) = app_record.as_mut() {
            if record.get("password_link").is_some_and(|v| !v.is_null()) {
                record["password_link"] = Value::Null;
                let bytes =
                    serde_json::to_vec_pretty(&record).map_err(|source| Transitions::Json {
                        context: "encode the application record",
                        source,
                    })?;
                // `applications/` belongs to the handler, which renders the status
                // page as _onboard: a root-owned record reads as missing to it.
                store.write_filed_application(token, &bytes).await?;
            }
        }

        // A password set through a link ends every page session the account
        // holds, as a change from the page does.
        session::close_all(store, username).await?;
        Ok::<(), Transitions>(())
    }
    .await;
    if let Err(e) = finished {
        // The password may be installed but the record was not finished, so the
        // link must stay retryable: it is settled spent only when the whole job
        // is, and a retry rewrites the same hash.
        let _ = store.remove("spent", &spent).await;
        return Err(e);
    }
    // The settlement, with the link cleared: `settle` appends it and removes
    // the file, which is why the remove is still the pass's last act.
    Ok(Settlement::applied(intent.application, None))
}

/// The password body's refusal: the plaintext is revoked from the file first,
/// because the file stays, and the refusal is what settles the intent. A failed
/// redaction still leaves the refusal recorded; the pass reports the failure so
/// the plaintext is not forgotten.
async fn password_refusal(
    store: &Store,
    file: &str,
    value: &Value,
    reason: impl ToString,
) -> Settlement {
    let reason = reason.to_string();
    match redact_password(store, file, value).await {
        Ok(()) => Settlement::refused(reason),
        Err(failure) => Settlement::Refused {
            reason,
            failure: Some(failure),
        },
    }
}

/// Remove a password intent's plaintext before its refusal leaves the file in
/// place. A refused intent is kept so the journal's line and the file agree, and
/// a retry is the operator's decision, but the plaintext must not stay in
/// `intents/` and every backup. The rewrite is the same atomic write, handed to
/// the directory's owner so the unprivileged handler can still read it.
pub(crate) async fn redact_password(
    store: &Store,
    file: &str,
    value: &Value,
) -> Result<(), Transitions> {
    let mut redacted = value.clone();
    let Some(object) = redacted.as_object_mut() else {
        return Ok(());
    };
    if object.remove("password").is_none() {
        return Ok(());
    }
    let bytes = serde_json::to_vec_pretty(&redacted).map_err(|source| Transitions::Json {
        context: "encode the intent",
        source,
    })?;
    store
        .write_intent_record(file, &bytes)
        .await
        .map_err(Transitions::from)
}

/// Give an open payment window its one extension, as `kyriakon-admin window extend`
/// asks. The new close is fourteen days past the old one, and the counter makes
/// a second extension a refusal: the window is a courtesy, not a free tier.
pub async fn window_extend(
    store: &Store,
    intent: WindowExtendIntent,
) -> Result<Settlement, Transitions> {
    // A refusal is journaled once and the intent is left in place, as the credit
    // path does; a new intent is the way to change the answer.
    if !store::is_payment_token(&intent.token) {
        return Ok(Settlement::refused(
            "the window extension's token is not a payment token",
        ));
    }
    if intent.days != 14 {
        return Ok(Settlement::refused(
            "a window extension is fourteen days and no other number",
        ));
    }
    if intent.reason.trim().is_empty() {
        return Ok(Settlement::refused("the window extension gives no reason"));
    }
    // A group's token names the group's one window, and it takes the same one
    // extension under the same rule.
    let join = match token_join(store, &intent.token).await {
        Ok(join) => join,
        Err(problem) => return Ok(Settlement::refused(&problem)),
    };
    if let Some(domain) = join.as_ref().and_then(|j| j.group.clone()) {
        let Some(mut group) = group_record(store, &domain).await? else {
            return Ok(Settlement::refused(
                "the token resolves to a group that is gone",
            ));
        };
        let new_close = {
            let mut target = PaymentTarget::group(&mut group);
            match target.extend_window(intent.days) {
                Ok(close) => close,
                Err(problem) => return Ok(Settlement::refused(problem.to_string())),
            }
        };
        let payment = group.payment.clone();
        let domain_key = group.domain.clone();
        store
            .update_group(&domain_key, move |current| {
                if let Some(group) = current.as_mut() {
                    group.payment = payment.clone();
                }
                Ok::<(), Transitions>(())
            })
            .await?;
        if let Some(token) = application_token(store, &group.site_owner).await {
            store
                .write_filed_payment(&token, &group.payment.as_payment())
                .await?;
        }
        return Ok(Settlement::line(
            "applied",
            ApplicationRef::group(group.site_owner.clone(), domain.to_string()),
            Some(format!(
                "the group's window now closes on {}",
                &new_close[..10.min(new_close.len())]
            )),
        ));
    }
    let (username, mut account, _payment) = match resolve_payment(store, &intent.token).await {
        Ok(found) => found,
        Err(problem) => return Ok(Settlement::refused(&problem)),
    };
    let new_close = {
        let mut target = PaymentTarget::account(&mut account);
        match target.extend_window(intent.days) {
            Ok(close) => close,
            Err(problem) => return Ok(Settlement::refused(problem.to_string())),
        }
    };
    let payment = account.payment.clone();
    store
        .update_account(&username, move |current| {
            if let Some(account) = current.as_mut() {
                account.payment = payment.clone();
            }
            Ok::<(), Transitions>(())
        })
        .await?;
    if let Some(payment) = account.payment.as_ref() {
        store.write_payment_copy(&username, payment).await?;
    }
    let application = store
        .account_application_text(&username)
        .await?
        .and_then(|copy| serde_json::from_str::<Value>(&copy).ok())
        .and_then(|copy| {
            Some(ApplicationRef::application(
                username.clone(),
                copy.get("status_token")?.as_str()?.to_string(),
            ))
        })
        .unwrap_or_else(|| ApplicationRef::account(username.clone()));
    Ok(Settlement::line(
        "applied",
        application.clone(),
        Some(format!(
            "the window now closes on {}",
            &new_close[..10.min(new_close.len())]
        )),
    ))
}

/// Close every payment window whose day has passed. A window with a credit
/// leaves the account active; one without a credit lapses it into the lifecycle
/// state where mail stays readable and published work stays up, stops sending,
/// uploading and pushing through `lapse-user.sh`, and starts the same forty-day
/// grace the failed-renewal path uses. The window's own state is the dedup key,
/// so a second pass lapses nothing twice.
///
/// A closing or suspended account is left alone: its state is a decision of its
/// own, and the payment sweep must not overwrite it.
pub async fn window_sweep(
    cfg: &DrainConfig,
    store: &Store,
    journal: &Journal,
) -> Result<(), Transitions> {
    let now = OffsetDateTime::now_utc();
    for username in store.list("accounts").await? {
        let Some(account) = sweep_account(cfg, store, journal, &username).await else {
            continue;
        };
        let Some(mut payment) = account.payment_state() else {
            continue;
        };
        let Some(window) = payment.window.as_ref() else {
            continue;
        };
        if window.state == WindowState::Closed {
            match account.state {
                // The account already lapsed; the notice is re-offered because
                // the notice record, not the window, is what stops a duplicate.
                Standing::Lapsed => {
                    if let Err(e) = lapse_notice(cfg, store, &username, &account, &payment).await {
                        e.report(&format!("the lapse notice for {username}"));
                    }
                }
                // A closure cancelled after the window closed must not leave an
                // active account with a closed window: the deletion clock would
                // stop for good (#892). The record is re-lapsed from the grace
                // it already held, so a late sweep does not restart the clock.
                Standing::Active if payment.paid_until.is_none() => {
                    if let Err(e) = run_script(cfg, "lapse-user.sh", &[username.as_str()]).await {
                        Transitions::from(e).report(&format!("stopping access for {username}"));
                        continue;
                    }
                    let grace = account
                        .grace_until
                        .clone()
                        .unwrap_or_else(|| util::date_after_days(40));
                    let account = store
                        .update_account(&username, |current| {
                            let Some(account) = current.as_mut() else {
                                return Err(Transitions::Lifecycle(Error::NoAccount {
                                    username: username.to_string(),
                                }));
                            };
                            if account.state == Standing::Active {
                                account.lapse(grace.clone());
                            }
                            Ok(account.clone())
                        })
                        .await?;
                    if let Err(e) = lapse_notice(cfg, store, &username, &account, &payment).await {
                        e.report(&format!("the lapse notice for {username}"));
                    }
                }
                _ => {}
            }
            continue;
        }
        if window.state != WindowState::Open || account.state != Standing::Active {
            continue;
        }
        let Some(closes) = OffsetDateTime::parse(&window.closes_at, &Rfc3339).ok() else {
            report_record(
                cfg,
                store,
                journal,
                "account",
                &username,
                &Transitions::Lifecycle(Error::WindowCloseDateUnreadable {
                    closes_at: window.closes_at.clone(),
                    username: username.to_string(),
                }),
            )
            .await;
            continue;
        };
        if now < closes {
            continue;
        }
        // A credit recorded before this pass is the member who paid on the last
        // day of the window: the date is set, so the window is closed as paid
        // and the account stays active.
        if payment.paid_until.is_some() {
            if let Some(window) = payment.window.as_mut() {
                window.state = WindowState::Paid;
            }
            store
                .update_account(&username, |current| {
                    if let Some(account) = current.as_mut() {
                        account.payment = Some(payment.clone());
                    }
                    Ok::<(), Transitions>(())
                })
                .await?;
            store.write_payment_copy(&username, &payment).await?;
            continue;
        }
        // Stop the three access paths before the record says lapsed. A script
        // failure leaves the window open, so the next pass tries again rather
        // than the account reading lapsed while it still sends and pushes.
        if let Err(e) = run_script(cfg, "lapse-user.sh", &[username.as_str()]).await {
            Transitions::from(e).report(&format!("stopping access for {username}"));
            continue;
        }
        let Some(window) = payment.window.as_mut() else {
            continue;
        };
        window.state = WindowState::Closed;
        let grace = util::date_after_days(40);
        // A new date does not prove a channel works, so a stop set by a bounce
        // stays until an operator resends or the member pays.
        // The notice prints the grace date, so it is rendered from the record
        // as written, not from the copy read before the update.
        let account = store
            .update_account(&username, |current| {
                let Some(account) = current.as_mut() else {
                    return Err(Transitions::Lifecycle(Error::NoAccount {
                        username: username.to_string(),
                    }));
                };
                account.state = Standing::Lapsed;
                account.grace_until = Some(grace.clone());
                account.payment = Some(payment.clone());
                Ok(account.clone())
            })
            .await?;
        store.write_payment_copy(&username, &payment).await?;
        if let Err(e) = lapse_notice(cfg, store, &username, &account, &payment).await {
            e.report(&format!("the lapse notice for {username}"));
        }
    }

    // The groups' own windows. A group lapses whole: every mailbox it holds
    // stops sending, uploading and pushing, one notice goes to the body, and the
    // date every mailbox is restored from is the group's.
    for domain in store.list("groups").await? {
        let Some(mut group) = sweep_group(cfg, store, journal, &domain).await else {
            continue;
        };
        if group.payment.no_charge {
            continue;
        }
        let Some(window) = group.payment.window.clone() else {
            continue;
        };
        if window.state == WindowState::Closed {
            // The group already lapsed; the notice is re-offered because the
            // notice record, not the window, is what stops a duplicate.
            if let Err(e) = group_lapse_notice(cfg, store, journal, &group, &window).await {
                e.report(&format!("the lapse notice for {domain}"));
            }
            continue;
        }
        if window.state != WindowState::Open {
            continue;
        }
        let Some(closes) = OffsetDateTime::parse(&window.closes_at, &Rfc3339).ok() else {
            report_record(
                cfg,
                store,
                journal,
                "group",
                &domain,
                &Transitions::Lifecycle(Error::GroupWindowCloseDateUnreadable {
                    closes_at: window.closes_at.clone(),
                    domain: domain.to_string(),
                }),
            )
            .await;
            continue;
        };
        if now < closes {
            continue;
        }
        // A credit recorded before this pass is the body that paid on the last
        // day: the date is set, so the window is closed as paid and nothing
        // lapses.
        if group.payment.paid_until.is_some() {
            if let Some(window) = group.payment.window.as_mut() {
                window.state = WindowState::Paid;
            }
            store.write_group_record(&group).await?;
            continue;
        }
        // Stop every mailbox before the group's record says lapsed, so the
        // record never reads lapsed while a mailbox still sends. A script
        // failure leaves the window open, and the next pass tries again. The
        // grace runs forty days from this pass, not from the close date, so a
        // sweep that runs late gives the body its whole forty days.
        let grace = util::date_after_days(40);
        let mut stopped = true;
        for mailbox in &group.accounts {
            // The account was deleted without pruning the group's list, so the
            // box has no mailbox to stop. Running the script would fail and
            // leave the window open forever; skip it and lapse the rest.
            if !account_on_box(cfg, mailbox)? {
                continue;
            }
            if let Err(e) = run_script(cfg, "lapse-user.sh", &[mailbox.as_str()]).await {
                Transitions::from(e).report(&format!("stopping access for {mailbox} in {domain}"));
                stopped = false;
                continue;
            }
            let account = match store.account(mailbox).await {
                Ok(Some(account)) => account,
                Ok(None) => continue,
                Err(e) => {
                    report_record(
                        cfg,
                        store,
                        journal,
                        "account",
                        mailbox,
                        &Transitions::from(e),
                    )
                    .await;
                    stopped = false;
                    continue;
                }
            };
            // A closing or suspended mailbox keeps its own state: the group's
            // lapse is not the decision that put it there. The check is repeated
            // under the lock, because a console suspension can land between the
            // read above and this write.
            if account.state != Standing::Active {
                continue;
            }
            store
                .update_account(mailbox, |current| {
                    if let Some(account) = current.as_mut() {
                        if account.state == Standing::Active {
                            account.state = Standing::Lapsed;
                            account.grace_until = Some(grace.clone());
                        }
                    }
                    Ok::<(), Transitions>(())
                })
                .await?;
        }
        if !stopped {
            continue;
        }
        if let Some(window) = group.payment.window.as_mut() {
            window.state = WindowState::Closed;
        }
        group.grace_until = Some(grace.clone());
        store.write_group_record(&group).await?;
        if let Err(e) = group_lapse_notice(cfg, store, journal, &group, &window).await {
            e.report(&format!("the lapse notice for {domain}"));
        }
    }
    Ok(())
}

/// The group's one lapse notice, in the words the account pages use and on the
/// address the body's application gave. It is recorded against the site owner,
/// once for the group rather than once per mailbox.
async fn group_lapse_notice(
    cfg: &DrainConfig,
    store: &Store,
    journal: &Journal,
    group: &GroupRecord,
    window: &Window,
) -> Result<(), Transitions> {
    let Some(to) = group_notice_recipient(cfg, store, journal, group).await else {
        return Ok(());
    };
    let closes_on = &window.closes_at[..10.min(window.closes_at.len())];
    let token = group.payment.token_ref.as_deref().unwrap_or("");
    let grace = group.grace_until.clone().unwrap_or_default();
    let subject = format!(
        "Your kyriakon.net payment window for {} has closed",
        group.domain
    );
    let body = format!(
        "The payment window for {} closed on {closes_on} and no payment was recorded.\n\n\
         {}\n\n\
         Your payment reference is {token}.\n\n\
         The grace runs until {grace}, forty days from the lapse, and a final notice comes\n\
         seven days before every account in the group is deleted.\n",
        group.domain,
        kyriakon_control_core::account::LAPSE_NOTE
    );
    notice::send_account_notice_retryable(
        cfg,
        store,
        &group.site_owner,
        notice::GROUP_LAPSED,
        &subject,
        &to,
        &body,
    )
    .await?;
    Ok(())
}

/// The group grace's midpoint, thirty days before the deletion, once for the
/// body. The lapse notice opened the grace and the final notice closes it, so
/// this one gives the body a month's warning before anything is erased.
async fn group_grace_notice(
    cfg: &DrainConfig,
    store: &Store,
    journal: &Journal,
    group: &GroupRecord,
    grace: time::Date,
) -> Result<(), Transitions> {
    let Some(to) = group_notice_recipient(cfg, store, journal, group).await else {
        return Ok(());
    };
    let grace = util::date_string(grace);
    let token = group.payment.token_ref.as_deref().unwrap_or("");
    let subject = format!(
        "The grace for your kyriakon.net group for {} ends on {grace}",
        group.domain
    );
    let body = format!(
        "The payment window for {} closed and no payment has been recorded.\n\n\
         {}\n\n\
         The grace ends on {grace}, thirty days from this notice. After that every\n\
         account in the group is deleted automatically. Paying restores the whole group.\n\n\
         Your payment reference is {token}.\n",
        group.domain,
        kyriakon_control_core::account::LAPSE_NOTE
    );
    notice::send_account_notice_retryable(
        cfg,
        store,
        &group.site_owner,
        notice::GROUP_GRACE,
        &subject,
        &to,
        &body,
    )
    .await?;
    Ok(())
}

/// The last notice before a lapsed group's grace ends, once for the body.
async fn group_final_notice(
    cfg: &DrainConfig,
    store: &Store,
    journal: &Journal,
    group: &GroupRecord,
    grace: time::Date,
) -> Result<bool, Transitions> {
    let Some(to) = group_notice_recipient(cfg, store, journal, group).await else {
        return Ok(false);
    };
    let grace = util::date_string(grace);
    let token = group.payment.token_ref.as_deref().unwrap_or("");
    let subject = format!(
        "Your kyriakon.net group for {} will be deleted in seven days",
        group.domain
    );
    let body = format!(
        "The payment window for {} closed and no payment was recorded.\n\n\
         Mail keeps arriving and stays readable, and everything the group published stays up,\n\
         but sending, uploading and pushing are stopped. Every account in the group is due to\n\
         be deleted on {grace}, seven days from this notice.\n\n\
         Your payment reference is {token}. If you have posted the money, write to\n\
         admin@kyriakon.net before that date.\n",
        group.domain
    );
    notice::send_account_notice_retryable(
        cfg,
        store,
        &group.site_owner,
        notice::GROUP_FINAL,
        &subject,
        &to,
        &body,
    )
    .await
    .map_err(Transitions::from)
}

/// Whether a lapsed group mailbox still has a body-level addressee. When it
/// does, the group's own grace and notice cover the mailbox. When the site
/// owner's record is gone there is nobody for a group notice to reach, so the
/// mailbox runs its own grace instead of waiting forever on the group.
async fn group_mailbox_has_addressee(
    cfg: &DrainConfig,
    store: &Store,
    journal: &Journal,
    account: &Account,
) -> bool {
    let Some(domain) = account.group.as_deref() else {
        return false;
    };
    let group = match group_record(store, domain).await {
        Ok(Some(group)) => group,
        Ok(None) => return false,
        Err(e) => {
            report_record(cfg, store, journal, "group", domain, &e).await;
            return true;
        }
    };
    match store.account(&group.site_owner).await {
        Ok(owner) => owner.is_some(),
        Err(e) => {
            Transitions::from(e).report(&format!(
                "the notice record for {} of {domain}",
                group.site_owner
            ));
            true
        }
    }
}

/// The lapse notice and the forty-day grace's own two events, run once per drain
/// pass after the windows: a final notice at `grace_until - 7` days, and the one
/// deletion transition at `grace_until`. The notice is deduplicated by its
/// `notices.jsonl` line, and the deletion is due-gated on the transition's own
/// journal id so a failed erase backs off rather than being retried every minute.
pub async fn grace_sweep(
    cfg: &DrainConfig,
    store: &Store,
    journal: &Journal,
) -> Result<(), Transitions> {
    let now = OffsetDateTime::now_utc();
    let today = now.date();
    for username in store.list("accounts").await? {
        let Some(account) = sweep_account(cfg, store, journal, &username).await else {
            continue;
        };
        // A lapsed group mailbox's grace is the group's: one conversation and
        // one deletion for the whole body, handled below. A suspended mailbox's
        // grace is its own, even inside a group: the suspension is a decision
        // about that mailbox, and deleting the paid, active group with it would
        // take its siblings down too. When the site owner's record is gone the
        // body has no addressee, so the mailbox runs its own grace and its own
        // recorded notice instead.
        if account.group.is_some()
            && account.state == Standing::Lapsed
            && group_mailbox_has_addressee(cfg, store, journal, &account).await
        {
            continue;
        }
        // A suspension runs the same clock as a lapse: the same final week and
        // the same deletion, with the reason carried into its final notice.
        if account.state != Standing::Lapsed && account.state != Standing::Suspended {
            continue;
        }
        let Some(grace_text) = account.grace_until.as_deref() else {
            continue;
        };
        let Some(grace) = util::parse_date(grace_text) else {
            report_record(
                cfg,
                store,
                journal,
                "account",
                &username,
                &Transitions::Lifecycle(Error::GraceDateUnreadable {
                    grace: grace_text.to_string(),
                    username: username.to_string(),
                }),
            )
            .await;
            continue;
        };
        if today >= grace {
            let id = format!("delete-{}-{}", username, account.created_at);
            if !due(journal, &id, now) {
                continue;
            }
            // The clock is stopped only when the operator ran `notice stop`
            // after the delivery reports said no lifecycle notice reached any
            // address: no channel reached the member, so the delete transition
            // must not run. The sweep reads the latched state rather than the
            // notice history, because a later notice that is also not delivered
            // must not restart the clock. `notice resend` clears it, and that
            // extends the grace.
            if account.notice_stopped.is_some() {
                continue;
            }
            // The final notice is sent, or found already recorded, before the
            // deletion: an enqueue that failed leaves no notice line, and the
            // account must not be erased without the warning it exists for.
            let warned = if account.state == Standing::Suspended {
                suspension_final_notice(cfg, store, &username, &account).await
            } else {
                final_notice(cfg, store, &username, &account).await
            };
            match warned {
                // This pass sent the notice for the first time. The text
                // promises seven days, so it gets them.
                Ok(true) => {
                    store
                        .update_account(&username, |current| {
                            if let Some(account) = current.as_mut() {
                                account.grace_until = Some(util::date_after_days(7));
                            }
                            Ok::<(), Transitions>(())
                        })
                        .await?;
                    continue;
                }
                Ok(false) => {}
                Err(e) => {
                    e.report(&format!("the final notice for {username}"));
                    continue;
                }
            }
            // This account's own card payment may still be queued unresolved:
            // the renewal it carries stops the deletion, however long ago it
            // arrived. A queued payment for another subscription does not.
            let subscription = account
                .payment_state()
                .and_then(|payment| payment.stripe.subscription);
            if crate::transitions::stripe::queued_payment_for(store, subscription.as_deref())
                .await?
            {
                continue;
            }
            if let Err(e) = delete_account(cfg, store, journal, &username, false).await {
                report_failure(cfg, store, journal, &id, "delete", &e).await;
            }
            continue;
        }
        // The grace's own reminder, while a month of it is left. It is skipped
        // once the final notice's week has begun, which is behind this branch.
        if account.state == Standing::Lapsed
            && today >= grace - Duration::days(30)
            && today < grace - Duration::days(7)
        {
            if let Err(e) = grace_notice(cfg, store, &username, &account).await {
                e.report(&format!("the grace notice for {username}"));
            }
        }
        if today >= grace - Duration::days(7) {
            let sent = if account.state == Standing::Suspended {
                suspension_final_notice(cfg, store, &username, &account).await
            } else {
                final_notice(cfg, store, &username, &account).await
            };
            if let Err(e) = sent {
                e.report(&format!("the final notice for {username}"));
            }
        }
    }

    // The groups whose grace has ended: one final notice, then one deletion of
    // every account in the group, keyed on the group's own journal id so a
    // failed erase backs off.
    for domain in store.list("groups").await? {
        let group = match group_record(store, &domain).await {
            Ok(Some(group)) => group,
            Ok(None) => continue,
            Err(e) => {
                e.report(&format!("reading {domain}'s grace"));
                continue;
            }
        };
        if group.payment.no_charge {
            continue;
        }
        if group
            .payment
            .window
            .as_ref()
            .is_none_or(|window| window.state != WindowState::Closed)
        {
            continue;
        }
        // The grace is the date the lapse wrote. A record that predates the
        // field has no grace to run, and a sweep that ran late does not get to
        // shorten it by measuring from the old close date.
        let Some(grace) = group.grace_until.as_deref().and_then(util::parse_date) else {
            report_record(
                cfg,
                store,
                journal,
                "group",
                &domain,
                &Transitions::Lifecycle(Error::GroupGraceDateUnreadable {
                    grace: group.grace_until.clone().unwrap_or_default(),
                    domain: domain.to_string(),
                }),
            )
            .await;
            continue;
        };
        if today >= grace {
            // The id carries the group's creation stamp, so a domain that is
            // removed and re-added gets its own deletion rather than matching
            // the first lifecycle's journal line.
            let id = format!("delete-group-{domain}-{}", group.created_at);
            if !due(journal, &id, now) {
                continue;
            }
            // A body's lifecycle notices are recorded against its site owner,
            // so the reports that say no address was reached are the operator's
            // evidence for `notice stop` on that account. The group's deletion
            // waits on the same latch: the person the body's mail names was not
            // reached. A read error is a failure to retry; an absent owner is a
            // body with no addressee.
            let owner = match store.account(&group.site_owner).await {
                Ok(owner) => owner,
                Err(e) => {
                    Transitions::from(e)
                        .report(&format!("the notice record for {}", group.site_owner));
                    continue;
                }
            };
            if owner
                .as_ref()
                .is_some_and(|owner| owner.notice_stopped.is_some())
            {
                continue;
            }
            if owner.is_some() {
                // The body's last notice must have left before its accounts
                // are erased, for the same reason the individual account
                // waits. A notice sent for the first time gets its seven days.
                match group_final_notice(cfg, store, journal, &group, grace).await {
                    Ok(true) => {
                        store
                            .update_group(&domain, |current| {
                                if let Some(group) = current.as_mut() {
                                    group.grace_until = Some(util::date_after_days(7));
                                }
                                Ok::<(), Transitions>(())
                            })
                            .await?;
                        continue;
                    }
                    Ok(false) => {}
                    Err(e) => {
                        e.report(&format!("the final notice for {domain}"));
                        continue;
                    }
                }
            } else {
                // No addressee exists, so no notice can be sent. Say so loudly
                // and let the member accounts finish their own recorded
                // notices before the group record goes. Erasing them silently
                // here is the failure this hold prevents.
                report_failure(
                    cfg,
                    store,
                    journal,
                    &format!("{id}-no-owner"),
                    "delete",
                    &Transitions::Lifecycle(Error::SiteOwnerGone {
                        owner: group.site_owner.clone(),
                        domain: domain.to_string(),
                    }),
                )
                .await;
                let mut remaining = None;
                for mailbox in &group.accounts {
                    match store.account(mailbox).await {
                        Ok(Some(_)) => {
                            remaining = Some(mailbox.clone());
                            break;
                        }
                        Ok(None) => {}
                        Err(e) => {
                            Transitions::from(e)
                                .report(&format!("the account record for {mailbox} in {domain}"));
                            remaining = Some(mailbox.clone());
                            break;
                        }
                    }
                }
                if remaining.is_some() {
                    continue;
                }
            }
            // The body's own card payment may still be queued unresolved: the
            // renewal it carries stops the deletion, however long ago it
            // arrived. A queued payment for another subscription does not.
            if crate::transitions::stripe::queued_payment_for(
                store,
                group.payment.stripe.subscription.as_deref(),
            )
            .await?
            {
                continue;
            }
            if let Err(e) = delete_group(cfg, store, journal, &group, &id).await {
                report_failure(cfg, store, journal, &id, "delete", &e).await;
            }
            continue;
        }
        if today >= grace - Duration::days(30) && today < grace - Duration::days(7) {
            if let Err(e) = group_grace_notice(cfg, store, journal, &group, grace).await {
                e.report(&format!("the grace notice for {domain}"));
            }
        }
        if today >= grace - Duration::days(7) {
            if let Err(e) = group_final_notice(cfg, store, journal, &group, grace).await {
                e.report(&format!("the final notice for {domain}"));
            }
        }
    }
    Ok(())
}

/// The contact address the member gave, when it validates as a mail header. It
/// is validated again because it becomes a mail header, and a record that
/// reached it from outside the drain is not trusted.
fn valid_contact(address: Option<&str>) -> Option<String> {
    address
        .filter(|addr| validate::address(addr).is_none())
        .map(str::to_string)
}

/// The address a group's mail table currently delivers to `mailbox`. The `own`
/// row the group provisioned is preferred while the retained application copy
/// still names it, and only when the table still delivers there: an alias may
/// have been repointed since its mailbox was made. `None` when no line on the
/// domain delivers into the mailbox.
fn group_route(
    cfg: &DrainConfig,
    copy: Option<&Record>,
    domain: &str,
    mailbox: &str,
) -> Result<Option<String>, Transitions> {
    let own = copy
        .and_then(|copy| group_addresses(copy).ok())
        .and_then(|(addresses, _)| {
            addresses
                .into_iter()
                .find(|address| address.own && address.mailbox == mailbox)
        })
        .map(|address| format!("{}@{domain}", address.address));
    let delivering =
        delivering_addresses(&cfg.virtuals, domain, mailbox).map_err(Transitions::from)?;
    if let Some(own) = own {
        if delivering.iter().any(|route| route == &own) {
            return Ok(Some(own));
        }
    }
    Ok(delivering.into_iter().next())
}

/// The address a group's lifecycle notice goes to: the site owner's account
/// first, then the application copy the approval left in their directory,
/// because provisioning writes a group mailbox's account without an outside
/// address of its own. Both are read through the typed accessors of #554, and
/// both are held to the same validation rule as a person's notice. Without an
/// outside address the notice follows the route the mail table actually
/// delivers, not a localpart formed from the account name.
async fn group_notice_address(
    cfg: &DrainConfig,
    store: &Store,
    group: &GroupRecord,
) -> Result<Option<String>, Transitions> {
    let Some(account) = store.account(&group.site_owner).await.map_err(|source| {
        Transitions::Lifecycle(Error::NoAddressee {
            domain: group.domain.clone(),
            source,
        })
    })?
    else {
        return Ok(None);
    };
    if let Some(to) = valid_contact(account.outside_address.as_deref()) {
        return Ok(Some(to));
    }
    let copy = store
        .account_application_text(&group.site_owner)
        .await
        .map_err(|source| {
            Transitions::Lifecycle(Error::NoAddressee {
                domain: group.domain.clone(),
                source,
            })
        })?
        .and_then(|text| serde_json::from_str::<Record>(&text).ok());
    if let Some(to) = copy
        .as_ref()
        .and_then(|copy| valid_contact(copy.outside_address.as_deref()))
    {
        return Ok(Some(to));
    }
    match group_route(cfg, copy.as_ref(), &group.domain, &group.site_owner)? {
        Some(to) => Ok(Some(to)),
        None => Err(Transitions::Lifecycle(Error::NoRoute {
            owner: group.site_owner.clone(),
            domain: group.domain.clone(),
        })),
    }
}

/// The recipient a group's lifecycle notice takes, or `None` when the site
/// owner's record cannot be read. The failure is reported against the owner
/// through the journal, which dedups the message and mails it once, and the
/// notice is skipped rather than sent to the platform address in the member's
/// place.
async fn group_notice_recipient(
    cfg: &DrainConfig,
    store: &Store,
    journal: &Journal,
    group: &GroupRecord,
) -> Option<String> {
    match group_notice_address(cfg, store, group).await {
        Ok(Some(to)) => Some(to),
        Ok(None) => {
            report_record(
                cfg,
                store,
                journal,
                "account",
                &group.site_owner,
                &Transitions::Lifecycle(Error::SiteOwnerGone {
                    owner: group.site_owner.clone(),
                    domain: group.domain.clone(),
                }),
            )
            .await;
            None
        }
        Err(error) => {
            report_record(cfg, store, journal, "account", &group.site_owner, &error).await;
            None
        }
    }
}

/// The grace notice: the midpoint of the forty days, when thirty of them are
/// left. The lapse notice opened the grace and the final notice closes it, so
/// this one repeats what still works and what has stopped and gives the member
/// a month's warning before anything is deleted.
async fn grace_notice(
    cfg: &DrainConfig,
    store: &Store,
    username: &str,
    account: &Account,
) -> Result<(), Transitions> {
    let grace = account.grace_until.as_deref().unwrap_or("");
    let token = account
        .payment_state()
        .and_then(|payment| payment.token_ref)
        .unwrap_or_default();
    let to = account.notice_address();
    let subject = format!("Your kyriakon.net account's grace ends on {grace} ({username})");
    let body = format!(
        "The payment window for {username} closed and no payment has been recorded.\n\n\
         {}\n\n\
         The grace ends on {grace}, thirty days from this notice. After that the account\n\
         is deleted automatically. Paying restores it.\n\n\
         Your payment reference is {token}.\n",
        kyriakon_control_core::account::LAPSE_NOTE
    );
    notice::send_account_notice_retryable(
        cfg,
        store,
        username,
        notice::PREPAID_GRACE,
        &subject,
        &to,
        &body,
    )
    .await?;
    Ok(())
}

/// The end of a lapsed group's grace: the domain comes down and every account in
/// it closes, through the same steps a `remove-group` intent runs. The group
/// record is removed last, so a retry after a crash still finds the accounts it
/// has to close.
async fn delete_group(
    cfg: &DrainConfig,
    store: &Store,
    journal: &Journal,
    group: &GroupRecord,
    id: &str,
) -> Result<(), Transitions> {
    if journal.has(id, "applied") {
        return remove_group_record(store, &group.domain).await;
    }
    let application = ApplicationRef::group(group.site_owner.clone(), group.domain.clone());
    if !journal.has(id, "applying") {
        write_journal(
            store,
            journal,
            &cfg.release,
            id,
            "delete",
            &application,
            "applying",
            Some("the group's grace ended, so every account in it is being erased"),
        )
        .await?;
    }
    // The body's subscription stops before the record that names it goes, so a
    // lapsed group is not billed again. The flag is written back so the pass
    // below does not send a second cancel.
    let mut group = group.clone();
    if cancel_stripe_if_active(cfg, &group.payment.stripe).await? {
        group.payment.stripe.cancel_at_period_end = true;
        store.write_group_record(&group).await?;
    }
    take_group_down(cfg, store, &group.domain).await?;
    write_journal(
        store,
        journal,
        &cfg.release,
        id,
        "delete",
        &application,
        "applied",
        Some("the domain and every account in it were removed; the ledger line stays"),
    )
    .await?;
    remove_group_record(store, &group.domain).await
}

/// The last notice before a lapsed account's grace ends. Its wording is #333's
/// to settle; what matters here is that it is sent once, seven days before the
/// deletion the same sweep performs.
async fn final_notice(
    cfg: &DrainConfig,
    store: &Store,
    username: &str,
    account: &Account,
) -> Result<bool, Transitions> {
    let grace = account.grace_until.as_deref().unwrap_or("");
    let token = account
        .payment_state()
        .and_then(|payment| payment.token_ref)
        .unwrap_or_default();
    let to = account.notice_address();
    let subject = "Your kyriakon.net account will be deleted in seven days".to_string();
    let body = format!(
        "The payment window for {username} closed and no payment was recorded.\n\n\
         Mail keeps arriving and stays readable, and everything you published stays up, but\n\
         sending, uploading and pushing are stopped. The account is due to be deleted on\n\
         {grace}, seven days from this notice.\n\n\
         Your payment reference is {token}. If you have posted the money, write to\n\
         admin@kyriakon.net before that date.\n"
    );
    notice::send_account_notice_retryable(
        cfg,
        store,
        username,
        notice::PREPAID_FINAL,
        &subject,
        &to,
        &body,
    )
    .await
    .map_err(Transitions::from)
}

/// The last notice before a suspended account's grace ends. It names the reason
/// again and the way to answer it, because the member's one chance to stop the
/// deletion is to write before the date, and it is separate from the lapse's
/// final notice so neither night's sweep sends the other's words.
async fn suspension_final_notice(
    cfg: &DrainConfig,
    store: &Store,
    username: &str,
    account: &Account,
) -> Result<bool, Transitions> {
    let grace = account.grace_until.as_deref().unwrap_or("");
    let reason = account.suspension_reason.as_deref().unwrap_or("");
    let to = account.notice_address();
    let subject = format!(
        "Your suspended kyriakon.net account is deleted in seven days: {reason} ({username})"
    );
    let body = format!(
        "The account {username} was suspended: {reason}\n\n\
         Outbound mail has stopped, and uploading to your site and pushing to git with\n\
         it. Inbound mail keeps arriving and stays readable, and your account page stays\n\
         open and shows this reason. The account is due to be deleted on {grace}, seven\n\
         days from this notice.\n\n\
         To answer it before then, reply to this message or write to\n\
         admin@kyriakon.net. A suspension the operator resolves is lifted with\n\
         `kyriakon-admin resume {username}` and the deletion does not run.\n"
    );
    notice::send_account_notice_retryable(
        cfg,
        store,
        username,
        notice::ACCOUNT_SUSPENDED_FINAL,
        &subject,
        &to,
        &body,
    )
    .await
    .map_err(Transitions::from)
}

/// `kyriakon-admin notice stop`: hold the account's grace clock after the
/// delivery reports say the lifecycle notices reached nobody. The reports are
/// unauthenticated inbound mail, so this decision is the operator's: the command
/// refuses unless a permanent failure is recorded for every address a lifecycle
/// notice went to, then latches the stop the sweep reads. `notice resend`
/// clears it.
pub async fn stop_notice(store: &Store, username: &str) -> Result<store::NoticeStop, Transitions> {
    if let Some(source) = validate::username_shape(username) {
        return Err(Transitions::Lifecycle(Error::InvalidUsername {
            username: username.to_string(),
            source,
        }));
    }
    if store.account(username).await?.is_none() {
        return Err(Transitions::Lifecycle(Error::NoAccount {
            username: username.to_string(),
        }));
    }
    if !bounce::every_address_failed(store, username).await? {
        return Err(Transitions::Lifecycle(Error::NoHardBounce {
            username: username.to_string(),
        }));
    }
    let Some(failed) = bounce::last_failure(store, username).await? else {
        return Err(Transitions::Lifecycle(Error::NoHardBounce {
            username: username.to_string(),
        }));
    };
    let stop = store::NoticeStop {
        address: failed.to.clone(),
        status: failed
            .delivery
            .as_ref()
            .map(|delivery| delivery.status.clone())
            .unwrap_or_default(),
        // The report's own time, which is what `show` prints; a hold is dated to
        // the bounce, not to the day the operator read it.
        at: failed
            .delivery
            .as_ref()
            .map(|delivery| delivery.at.clone())
            .unwrap_or_else(util::filed_at),
    };
    let latched = stop.clone();
    // Under the account's own lock, like every other account write from a
    // separate process.
    store
        .update_account(username, move |current| {
            if let Some(account) = current {
                account.notice_stopped = Some(latched);
            }
            Ok::<(), Transitions>(())
        })
        .await?;
    Ok(stop)
}

/// `kyriakon-admin notice resend`: the runbook's step for a lifecycle notice
/// that hard-bounced at every address the account holds. It sends the notice
/// again over a channel the operator names, records the send, clears the latch
/// and restarts the grace at forty days from today, so nothing is deleted
/// before the member has a chance to read it.
///
/// The account's own clock is used when it is lapsed or suspended. Otherwise
/// the site owner's body is used: a group's lifecycle notices are recorded
/// against that account, so the latch that stops the group's deletion lives
/// there. `--group` names the body when one owner has more than one.
///
/// The send comes before either record changes. A failed enqueue takes its
/// notice line back, and the date and latch stay where they were, so the next
/// attempt is the same attempt rather than a resend nobody saw.
pub async fn resend_notice(
    cfg: &DrainConfig,
    store: &Store,
    username: &str,
    to: Option<&str>,
    group: Option<&str>,
) -> Result<(String, String), Transitions> {
    if let Some(source) = validate::username_shape(username) {
        return Err(Transitions::Lifecycle(Error::InvalidUsername {
            username: username.to_string(),
            source,
        }));
    }
    let Some(account) = store.account(username).await? else {
        return Err(Transitions::Lifecycle(Error::NoAccount {
            username: username.to_string(),
        }));
    };
    if let Some(domain) = group {
        if let Some(source) = validate::domain(domain) {
            return Err(Transitions::Lifecycle(Error::InvalidDomain {
                domain: domain.to_string(),
                source,
            }));
        }
        return resend_group(cfg, store, &account, username, domain, to).await;
    }
    if account.state == Standing::Lapsed || account.state == Standing::Suspended {
        return resend_account(cfg, store, account, username, to).await;
    }
    // An active site owner whose body's clock is stopped: the group is the
    // clock the resend is for.
    let mut candidates = Vec::new();
    for domain in store.list("groups").await? {
        let Some(record) = store.group(&domain).await? else {
            continue;
        };
        if record.site_owner != username
            || record.payment.no_charge
            || record
                .payment
                .window
                .as_ref()
                .is_none_or(|window| window.state != WindowState::Closed)
            || record.grace_until.is_none()
        {
            continue;
        }
        candidates.push(record.domain);
    }
    match candidates.as_slice() {
        [] => Err(Transitions::Lifecycle(Error::NoGraceClock {
            username: username.to_string(),
            standing: account.state,
        })),
        [domain] => resend_group(cfg, store, &account, username, domain, to).await,
        many => Err(Transitions::Lifecycle(Error::SeveralLapsedGroups {
            username: username.to_string(),
            domains: many.to_vec(),
        })),
    }
}

/// The account's own resend.
async fn resend_account(
    cfg: &DrainConfig,
    store: &Store,
    account: Account,
    username: &str,
    to: Option<&str>,
) -> Result<(String, String), Transitions> {
    let to = resend_address(to, &account)?;
    let token = account
        .payment_state()
        .and_then(|payment| payment.token_ref)
        .unwrap_or_default();
    let reason = account.suspension_reason.clone().unwrap_or_default();
    let grace = util::date_after_days(40);
    let (kind, subject, body) = if account.state == Standing::Suspended {
        (
            notice::ACCOUNT_SUSPENDED_FINAL,
            format!(
                "Your suspended kyriakon.net account: notice re-sent, grace ends {grace} \
                 ({username})"
            ),
            format!(
                "The account {username} was suspended: {reason}\n\n\
                 Earlier notices did not reach you at any address we hold, so this one is\n\
                 being sent again. Outbound mail has stopped, and uploading to your site\n\
                 and pushing to git with it. Inbound mail keeps arriving and stays\n\
                 readable, and your account page stays open and shows this reason. The\n\
                 account is due to be deleted on {grace}, forty days from this notice.\n\n\
                 To answer it, reply to this message or write to admin@kyriakon.net.\n"
            ),
        )
    } else {
        (
            notice::PREPAID_FINAL,
            format!("Your kyriakon.net account: notice re-sent, grace ends {grace} ({username})"),
            format!(
                "The payment window for {username} closed and no payment was recorded.\n\n\
                 Earlier notices did not reach you at any address we hold, so this one is\n\
                 being sent again. Mail keeps arriving and stays readable, and everything\n\
                 you published stays up, but sending, uploading and pushing are stopped.\n\
                 The account is due to be deleted on {grace}, forty days from this notice.\n\n\
                 Your payment reference is {token}. If you have posted the money, write to\n\
                 admin@kyriakon.net before that date.\n"
            ),
        )
    };
    notice::send_again_retryable(cfg, store, username, kind, &subject, &to, &body).await?;
    // The working channel has to outlive this command: the day-33 final notice
    // reads notice_address, so a resend to a new address that is not persisted
    // would bounce again and re-latch the clock the resend just cleared.
    store
        .update_account(username, |current| {
            let Some(account) = current.as_mut() else {
                return Err(Transitions::Lifecycle(Error::NoAccount {
                    username: username.to_string(),
                }));
            };
            if to != account.notice_address() {
                account.outside_address = Some(to.clone());
            }
            account.grace_until = Some(grace.clone());
            account.notice_stopped = None;
            Ok(())
        })
        .await?;
    Ok((to, grace))
}

/// A body's resend. The group's date moves on the group record and the notice
/// is recorded against the site owner, which is where the latch is.
async fn resend_group(
    cfg: &DrainConfig,
    store: &Store,
    account: &Account,
    username: &str,
    domain: &str,
    to: Option<&str>,
) -> Result<(String, String), Transitions> {
    let Some(group) = store.group(domain).await? else {
        return Err(Transitions::Lifecycle(Error::NoGroup {
            domain: domain.to_string(),
        }));
    };
    if group.site_owner != username {
        return Err(Transitions::Lifecycle(Error::NotOwnGroup {
            domain: domain.to_string(),
            username: username.to_string(),
        }));
    }
    if group.payment.no_charge {
        return Err(Transitions::Lifecycle(Error::NoCharge {
            domain: domain.to_string(),
        }));
    }
    if group
        .payment
        .window
        .as_ref()
        .is_none_or(|window| window.state != WindowState::Closed)
    {
        return Err(Transitions::Lifecycle(Error::WindowNotClosed {
            domain: domain.to_string(),
        }));
    }
    if group.grace_until.is_none() {
        return Err(Transitions::Lifecycle(Error::NoGraceDate {
            domain: domain.to_string(),
        }));
    }
    let to = resend_address(to, account)?;
    let grace = util::date_after_days(40);
    let subject = format!(
        "Your kyriakon.net group for {domain}: notice re-sent, grace ends {grace} ({username})"
    );
    let body = format!(
        "The payment window for {domain} closed and no payment has been recorded.\n\n\
         Earlier notices did not reach you at any address we hold, so this one is being\n\
         sent again. Every account in the group is due to be deleted on {grace}, forty\n\
         days from this notice. Mail keeps arriving and stays readable, and everything\n\
         the group published stays up, but sending, uploading and pushing are stopped.\n\n\
         If you have posted the money, write to admin@kyriakon.net before that date.\n"
    );
    notice::send_again_retryable(
        cfg,
        store,
        username,
        notice::GROUP_FINAL,
        &subject,
        &to,
        &body,
    )
    .await?;
    store
        .update_group(domain, |current| {
            let Some(group) = current.as_mut() else {
                return Err(Transitions::Lifecycle(Error::NoGroup {
                    domain: domain.to_string(),
                }));
            };
            group.grace_until = Some(grace.clone());
            Ok(())
        })
        .await?;
    // The latch is on the site owner's account, and the group's date has moved,
    // so clear it last: a failure here leaves the sweep refusing, not deleting.
    // The group's later notices go to the site owner's notice_address, so a
    // working channel named here has to be recorded there, not just used once.
    store
        .update_account(username, |current| {
            let Some(account) = current.as_mut() else {
                return Err(Transitions::Lifecycle(Error::NoAccount {
                    username: username.to_string(),
                }));
            };
            if to != account.notice_address() {
                account.outside_address = Some(to.clone());
            }
            account.notice_stopped = None;
            Ok(())
        })
        .await?;
    Ok((to, grace))
}

/// The address a resend goes to: the operator's when they named one that is a
/// mail address, and otherwise the platform mailbox, which a lapsed or
/// suspended account can still read.
fn resend_address(to: Option<&str>, account: &Account) -> Result<String, Transitions> {
    match to {
        Some(to) => {
            if let Some(source) = validate::address(to) {
                return Err(Transitions::Lifecycle(Error::InvalidAddress {
                    address: to.to_string(),
                    source,
                }));
            }
            Ok(to.to_string())
        }
        None => Ok(account.platform_address()),
    }
}

/// The lapse notice. The words that say what still works and what stopped are
/// `account::LAPSE_NOTE`, the same constant both account pages render, so the mail
/// and the page cannot drift.
async fn lapse_notice(
    cfg: &DrainConfig,
    store: &Store,
    username: &str,
    account: &Account,
    payment: &Payment,
) -> Result<(), Transitions> {
    let window = payment
        .window
        .as_ref()
        .ok_or_else(|| Transitions::Lifecycle(Error::LapsedNoWindow))?;
    let closes_on = &window.closes_at[..10.min(window.closes_at.len())];
    let token = payment.token_ref.as_deref().unwrap_or("");
    let grace = account.grace_until.as_deref().unwrap_or("");
    let to = account.notice_address();
    let subject = "Your kyriakon.net payment window has closed".to_string();
    let body = format!(
        "The payment window for {username} closed on {closes_on} and no payment was recorded.\n\n\
         {}\n\n\
         Your payment reference is {token}.\n\n\
         The grace runs until {grace}, forty days from the lapse, and a final notice comes\n\
         seven days before the end.\n",
        kyriakon_control_core::account::LAPSE_NOTE
    );
    notice::send_account_notice_retryable(
        cfg,
        store,
        username,
        notice::PREPAID_LAPSED,
        &subject,
        &to,
        &body,
    )
    .await?;
    Ok(())
}

/// `kyriakon-admin suspend`: the AUP ladder's third rung, run now. It does the
/// runbook's suspension step: the shared lapse script stops sending, uploading
/// and pushing, the reason is written where the account page reads it, and the
/// notice carries the reason and how to answer. Taking the vhosts down stays the
/// operator's step, because it edits generated include files rather than the
/// account.
///
/// The access change comes before the record says suspended, as the lapse's
/// does: a script failure leaves the account as it was rather than reading
/// suspended while it still sends. A second run records nothing new, because the
/// notice is deduplicated on its type and subject.
pub async fn suspend(
    cfg: &DrainConfig,
    store: &Store,
    journal: &Journal,
    username: &str,
    reason: &str,
) -> Result<(), Transitions> {
    if let Some(source) = validate::username_shape(username) {
        return Err(Transitions::Lifecycle(Error::InvalidUsername {
            username: username.to_string(),
            source,
        }));
    }
    let reason = reason.trim();
    if reason.is_empty() {
        return Err(Transitions::Lifecycle(Error::SuspensionReasonEmpty));
    }
    let Some(account) = store.account(username).await? else {
        return Err(Transitions::Lifecycle(Error::NoAccount {
            username: username.to_string(),
        }));
    };
    // The id is the account's own, so a retry after a crash finishes the same
    // suspension rather than starting a second one.
    let id = format!("suspend-{username}-{}", account.created_at);
    let application = ApplicationRef::account(username.to_string());
    if !journal.has(&id, "applying") {
        write_journal(
            store,
            journal,
            &cfg.release,
            &id,
            "suspend",
            &application,
            "applying",
            Some(reason),
        )
        .await?;
    }
    run_script(cfg, "lapse-user.sh", &[username]).await?;
    let account = store
        .update_account(username, |current| {
            let Some(account) = current.as_mut() else {
                return Err(Transitions::Lifecycle(Error::NoAccount {
                    username: username.to_string(),
                }));
            };
            account.suspend(reason);
            // The suspension enters the same forty-day grace as a lapse. A retry
            // keeps the date it first set, and a stop a bounce set stays with the
            // clock, because a new date does not prove a channel works.
            if account.grace_until.is_none() {
                account.grace_until = Some(util::date_after_days(40));
            }
            Ok(account.clone())
        })
        .await?;
    if !journal.has(&id, "applied") {
        write_journal(
            store,
            journal,
            &cfg.release,
            &id,
            "suspend",
            &application,
            "applied",
            Some(&format!(
                "the grace ends on {}",
                account.grace_until.as_deref().unwrap_or("")
            )),
        )
        .await?;
    }
    let to = account.notice_address();
    // The reason is in the subject, so a corrected reason is a new notice and a
    // rerun of the same one stays deduplicated.
    let subject = format!("Your kyriakon.net account is suspended: {reason} ({username})");
    let body = format!(
        "The account {username} has been suspended: {reason}\n\n\
         Outbound mail has stopped, and uploading to your site and pushing to git with\n\
         it. Inbound mail keeps arriving and stays readable, and your account page stays\n\
         open and shows this reason. The operator takes the published site and Gemini\n\
         capsule down as part of the same step.\n\n\
         To answer it, reply to this message or write to admin@kyriakon.net. A suspension\n\
         that is not resolved enters the same forty-day grace as an unpaid account, and\n\
         that grace ends in deletion.\n"
    );
    notice::send_account_notice_retryable(
        cfg,
        store,
        username,
        notice::ACCOUNT_SUSPENDED,
        &subject,
        &to,
        &body,
    )
    .await?;
    Ok(())
}

/// What a resume actually did, which the console prints and its exit status
/// carries (#904). A resume is not always a restoration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Resume {
    Active,
    LeftLapsed,
}

/// `kyriakon-admin resume`: the inverse of a suspension. A member whose payment
/// is still in order returns to active: the three access paths come back
/// through the shared lapse script, and the reason and the grace the suspension
/// started are cleared. A lapsed account stays lapsed rather than regaining
/// access with its window still closed, so resolving a suspension does not
/// silently undo the payment lapse.
pub async fn resume(
    cfg: &DrainConfig,
    store: &Store,
    journal: &Journal,
    username: &str,
) -> Result<Resume, Transitions> {
    if let Some(source) = validate::username_shape(username) {
        return Err(Transitions::Lifecycle(Error::InvalidUsername {
            username: username.to_string(),
            source,
        }));
    }
    let Some(account) = store.account(username).await? else {
        return Err(Transitions::Lifecycle(Error::NoAccount {
            username: username.to_string(),
        }));
    };
    if account.state != Standing::Suspended {
        return Err(Transitions::Lifecycle(Error::NotSuspended {
            username: username.to_string(),
        }));
    }
    let id = format!("resume-{username}-{}", account.created_at);
    let application = ApplicationRef::account(username.to_string());
    write_journal(
        store,
        journal,
        &cfg.release,
        &id,
        "resume",
        &application,
        "applying",
        account.suspension_reason.as_deref(),
    )
    .await?;
    // A group mailbox carries no payment of its own: the group holds it, so a
    // resume inside a lapsed body restores the mailbox into a window that is
    // still closed.
    let lapsed = if let Some(domain) = account.group.as_deref() {
        group_record(store, domain).await?.is_some_and(|group| {
            group.payment.paid_until.is_none()
                && group
                    .payment
                    .window
                    .as_ref()
                    .is_some_and(|window| window.state == WindowState::Closed)
        })
    } else {
        account.payment_state().is_some_and(|payment| {
            payment.paid_until.is_none()
                && payment
                    .window
                    .as_ref()
                    .is_some_and(|window| window.state == WindowState::Closed)
        })
    };
    if !lapsed {
        run_script(cfg, "lapse-user.sh", &["--restore", username]).await?;
    }
    let standing = store
        .update_account(username, |current| {
            let Some(account) = current.as_mut() else {
                return Err(Transitions::Lifecycle(Error::NoAccount {
                    username: username.to_string(),
                }));
            };
            let standing = account.resume(lapsed)?;
            Ok(standing)
        })
        .await?;
    write_journal(
        store,
        journal,
        &cfg.release,
        &id,
        "resume",
        &application,
        "applied",
        (standing == Standing::Lapsed).then_some("left lapsed: the payment window is closed"),
    )
    .await?;
    Ok(if standing == Standing::Active {
        Resume::Active
    } else {
        Resume::LeftLapsed
    })
}

/// The lifecycle's one deletion transition. `kyriakon-admin delete` calls it
/// directly, and a closing account reaches it through the drain's sweep, so an
/// erasure from the page and one from the console cannot take different paths.
///
/// The order is the runbook's: scripts/delete-user.sh removes the vhost files
/// and their indexes first, reloads the daemons, then the published tree, the
/// member's certificate, the OS account and home (Maildir and repositories),
/// the quota record and the store directory, and regenerates the finger page.
/// The published mail key goes next, through scripts/publish-mail-key.sh
/// --remove, so a name reused after the hold cannot meet a publish that refuses
/// to replace a key the deleted member left behind; the keyring entry and the
/// token index entry are the drain's and go after it:
/// the account record is what names the token, so removing the record first is
/// what makes the surviving ledger line unlinkable. The ledger line itself is
/// never touched.
///
/// Idempotent on a replay: the journal id carries the account's `created_at`, so
/// a name reused after the ninety-day hold gets its own deletion, and every step
/// treats an already-absent path as done. A retry after a partial pass can still
/// find the token by its `TokenRecord.username` even when `account.json` has
/// gone, and the journal's `applying` line is what `purge_closing`'s sweep
/// resumes from once the account directory has gone too.
pub async fn delete_account(
    cfg: &DrainConfig,
    store: &Store,
    journal: &Journal,
    username: &str,
    refuse_site_owner: bool,
) -> Result<(), Transitions> {
    if let Some(source) = validate::username_shape(username) {
        return Err(Transitions::Lifecycle(Error::InvalidUsername {
            username: username.to_string(),
            source,
        }));
    }
    // The account record is read before the journal line so the answer can name
    // a refund from the token's ledger lines. A record that has already gone is
    // a retry: there is nothing left to answer, and the remaining cleanup below
    // still runs.
    let account = store.account(username).await?;
    // The id carries the account's creation stamp, so a name reused after the
    // ninety-day hold gets its own deletion rather than matching the first
    // lifecycle's journal line. Without it a second account with the same name
    // would read as already deleted.
    let Some(account) = account else {
        // The record has gone: a retry after a partial pass, or a name that is
        // not here. Only the publication cleanup can be left, and every step is
        // safe over an already-absent path. A pending journal line is the one
        // retry that can also record completion.
        let id = journal.pending_delete_for(username);
        // Boxed for the same reason the sweep's call is: `delete_account` is
        // awaited from the drain's own future.
        Box::pin(finish_erasure(cfg, store, journal, id.as_deref(), username)).await?;
        return Ok(());
    };
    // The same guard the page's close uses: the console `delete` and the purge
    // both reach this one transition, and neither may remove the tree a body's
    // site is rooted at while the group still names this mailbox as owner.
    if refuse_site_owner {
        if let Some(domain) = owning_group(store, &account).await? {
            return Err(Transitions::Lifecycle(Error::SiteOwnerNeedsReplacement {
                domain,
                username: username.to_string(),
            }));
        }
    }
    let id = format!("delete-{}-{}", username, account.created_at);
    if journal.has(&id, "applied") {
        return Ok(());
    }
    let application = ApplicationRef::account(username.to_string());
    if !journal.has(&id, "applying") {
        write_journal(
            store,
            journal,
            &cfg.release,
            &id,
            "delete",
            &application,
            "applying",
            Some("the account is being erased"),
        )
        .await?;
    }

    // A card subscription stops before the token and the record that name it
    // go. A failure here fails the pass, so the intent stays for the backoff
    // rather than the record going while Stripe keeps billing.
    if let Some(payment) = account.payment_state() {
        cancel_stripe_if_active(cfg, &payment.stripe).await?;
    }

    // The full answer goes into the journal, which outlives the account. The
    // store directory, including its `notices.jsonl`, is deleted below, so a
    // notice recorded there is not the durable copy. The notice itself is sent
    // only to the outside address when there is one: the member's own mailbox is
    // about to be removed, and a message enqueued to it would not be a reliable
    // answer.
    let refund = erasure_refund(store, &account).await?;
    let body = kyriakon_control_core::account::requests::erasure_answer(refund.as_deref());
    if !journal.has(&id, "erasure-answer") {
        write_journal(
            store,
            journal,
            &cfg.release,
            &id,
            "delete",
            &application,
            "erasure-answer",
            Some(&body),
        )
        .await?;
    }
    if let Some(to) = account.outside_address.as_deref() {
        notice::send_account_notice_retryable(
            cfg,
            store,
            username,
            "account.erasure",
            "Your kyriakon.net account is being erased",
            to,
            &body,
        )
        .await?;
    }

    // A mailbox deleted on its own clock leaves its group's routes and list with
    // its record: mail to the body's address must not point at a box that has
    // gone, and a group that still named it would try to lapse it forever. The
    // group itself and its other mailboxes are left alone. This runs before
    // delete-user.sh removes the account, so a retry after a failure still knows
    // which group to clean.
    if let Some(domain) = account.group.as_deref() {
        remove_addresses(&cfg.virtuals, domain, username)?;
        remove_senders_for_domain(&cfg.mail_from, domain, username)?;
        // Reload even when this pass changed nothing: a previous pass may have
        // written the tables and failed the reload, and the intent retries. A
        // group-mailbox deletion is rare, so one redundant reload is cheaper
        // than a daemon left mapping a body address to a deleted mailbox.
        run_script(cfg, "reload-smtpd.sh", &[]).await?;
        if let Some(group) = group_record(store, domain).await? {
            if group.accounts.iter().any(|mailbox| mailbox == username) {
                store
                    .update_group(domain, |current| {
                        if let Some(group) = current.as_mut() {
                            group.accounts.retain(|mailbox| mailbox != username);
                        }
                        Ok::<(), Transitions>(())
                    })
                    .await?;
            }
        }
    }

    close_box_account(cfg, store, username).await?;
    close_group_tokens(store, &[username.to_string()]).await?;

    write_journal(
        store,
        journal,
        &cfg.release,
        &id,
        "delete",
        &application,
        "applied",
        Some("the account, its home and its store record were removed; the ledger line stays"),
    )
    .await
}

/// The five steps every closed account takes: hold its name for ninety days,
/// drop the stored upload key, run scripts/delete-user.sh, publish the mail
/// key's removal, and drop the box keyring entry. Shared by `delete_account`
/// and a group mailbox's closure, so the two cannot disagree about a closed
/// account and a name reused after the hold can publish again.
///
/// The publish removal goes before the keyring entry because
/// scripts/check-keyring-drift.sh alerts on a published key the box no longer
/// serves: publishing first leaves only the seven days the check allows a key
/// on the box and not yet in the published set. The keyring entry goes after
/// the account, because the encryptor failing closed for a mailbox that still
/// exists would bounce its mail. A missing key, publication or keyring entry is
/// already done, which is what makes a retry safe.
pub(super) async fn close_box_account(
    cfg: &DrainConfig,
    store: &Store,
    username: &str,
) -> Result<(), Transitions> {
    hold_name(store, username).await?;
    store.remove("keys", &format!("{username}.pub")).await?;
    run_script(cfg, "delete-user.sh", &[username]).await?;
    remove_published_key(cfg, username).await?;
    remove_keyring_entry(cfg, username).await?;
    Ok(())
}

/// The refund fact the erasure answer carries: the token's recorded refund, or
/// nothing when the ledger has none. Read from the ledger rather than the
/// account because the refund is a ledger line and the account record is about
/// to go.
async fn erasure_refund(store: &Store, account: &Account) -> Result<Option<String>, Transitions> {
    let Some(token) = account.payment_state().and_then(|p| p.token_ref) else {
        return Ok(None);
    };
    let Some(refund) = Ledger::open(store).refunds(&token).await?.pop() else {
        return Ok(None);
    };
    let amount = refund
        .amount_gbp
        .as_deref()
        .map(|a| a.trim_start_matches('-'))
        .unwrap_or("0.00");
    let on = refund.received_on.as_deref().unwrap_or("an earlier date");
    Ok(Some(format!(
        "A refund of GBP {amount} was recorded on {on}; it is settled separately and is not affected by this closure."
    )))
}

/// Unpublish the account's mail key, `keys/<localpart>.asc` in the repository.
/// `scripts/publish-mail-key.sh --remove` opens the deletion through the same
/// token the approval published the key with, and a non-zero exit fails the
/// transition so the intent is retried. A key that was never published is
/// already done, which is what makes a retry safe.
///
/// This runs before the box keyring entry goes, because
/// `scripts/check-keyring-drift.sh` alerts on a published key the box no longer
/// serves: publishing the removal first keeps that signal to the window the
/// change takes to merge.
pub(super) async fn remove_published_key(
    cfg: &DrainConfig,
    username: &str,
) -> Result<(), Transitions> {
    run_script(
        cfg,
        "publish-mail-key.sh",
        &["--remove", username, cfg.keyring_publish_token.as_str()],
    )
    .await
    .map_err(Transitions::from)
}

/// Drop one account's published key from the box keyring. A missing directory or
/// file is already done, which is what makes a retry safe.
pub(super) async fn remove_keyring_entry(
    cfg: &DrainConfig,
    username: &str,
) -> Result<(), Transitions> {
    let path = kyriakon_control_core::mail::keycheck::keyring_file(&cfg.keyring_dir, username);
    match tokio::fs::remove_file(&path).await {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(Transitions::Lifecycle(Error::RemoveFile {
            path,
            source: e,
        })),
    }
}

/// Finish an erasure whose store record has gone: the steps `close_box_account`
/// runs after `delete-user.sh`, plus the journal's `applied` line when a
/// deletion intent is still pending. `delete_account` reaches it after a partial
/// pass, and [`finish_pending_deletes`] reaches it from the journal once the
/// account directory is no longer there to enumerate.
///
/// `delete-user.sh` is rerun only when the box still holds the account, which is
/// a script that itself failed partway rather than work already done. Every
/// other step treats an already-absent key or entry as done.
async fn finish_erasure(
    cfg: &DrainConfig,
    store: &Store,
    journal: &Journal,
    id: Option<&str>,
    username: &str,
) -> Result<(), Transitions> {
    if account_on_box(cfg, username)? {
        run_script(cfg, "delete-user.sh", &[username]).await?;
    }
    store.remove("keys", &format!("{username}.pub")).await?;
    remove_published_key(cfg, username).await?;
    remove_keyring_entry(cfg, username).await?;
    close_group_tokens(store, &[username.to_string()]).await?;
    if let Some(id) = id {
        write_journal(
            store,
            journal,
            &cfg.release,
            id,
            "delete",
            &ApplicationRef::account(username),
            "applied",
            Some("the account, its home and its store record were removed; the ledger line stays"),
        )
        .await?;
    }
    Ok(())
}

/// The group whose site this account owns, if any. A person's account, a group
/// mailbox that does not own the site, and an account whose group record has
/// gone all return `None`.
async fn owning_group(store: &Store, account: &Account) -> Result<Option<String>, Transitions> {
    let Some(domain) = account.group.as_deref() else {
        return Ok(None);
    };
    let Some(group) = store.group(domain).await? else {
        return Ok(None);
    };
    Ok((group.site_owner == account.username).then(|| domain.to_string()))
}

/// Apply one `close` intent: put the account into `closing` with its seven-day
/// window. The deletion itself is the sweep's, so the account works normally
/// until the window ends and a replayed intent changes nothing. The session that
/// proves the request is `verify`'s.
pub async fn close_account(
    cfg: &DrainConfig,
    store: &Store,
    intent: CloseIntent,
) -> Result<Settlement, Transitions> {
    if intent.kind != "close" {
        return Err(Transitions::Lifecycle(Error::NotCloseIntent {
            kind: intent.kind.clone(),
        }));
    }
    let application = ApplicationRef::account(intent.username.clone());
    let Some(mut account) = store.account(&intent.username).await? else {
        // The account the handler authenticated has already gone. That is a
        // closed request, not new work.
        return Ok(account_gone(&intent.username));
    };
    // A body's site owner cannot leave through the account path: the tree, the
    // vhost, the capsule map and the group's notice address all name their
    // home. Refuse before the request line, the Stripe call or the state write,
    // so a retry changes nothing and the account keeps working. `group remove`
    // is the whole-body route; the address remove with a replacement is the
    // handover route the message names.
    if let Some(domain) = owning_group(store, &account).await? {
        return Ok(Settlement::refused(
            Error::SiteOwnerNeedsReplacement {
                domain,
                username: intent.username.clone(),
            }
            .to_string(),
        ));
    }
    // Every data-subject request gets one line, whether it arrived from the page
    // or the console. The id is the intent's, so a retry after the state write
    // sees the line already there rather than appending a second one.
    let today = util::date_after_days(0);
    let request = kyriakon_control_core::account::requests::NewRequest {
        username: &intent.username,
        kind: "erasure",
        received: &today,
        evidence: "the account page, with the mail password re-entered",
        identity: "password",
        note: Some("closure filed from the account page"),
        identity_at: None,
        fee_at: None,
        id: Some(&intent.id),
    };
    if let Err(e) = kyriakon_control_core::account::requests::record(store, request).await {
        if !matches!(
            &e,
            kyriakon_control_core::account::Error::AlreadyRecorded { .. }
        ) {
            return Err(Transitions::from(e));
        }
    }
    if account.state == Standing::Closing {
        return Ok(Settlement::line(
            "applied",
            application,
            Some("the account was already closing".to_string()),
        ));
    }
    // A card subscription stops when the closure is filed, not when the sweep
    // erases the record seven days later: the member asked for the closure, and
    // a closing account under a live subscription is a card charged for a
    // mailbox nobody uses. The flag is saved with the state, so a retry is
    // refused by the record rather than sent to Stripe again.
    let mut stopped_renewal = false;
    if let Some(payment) = account.payment.as_mut() {
        if cancel_stripe_if_active(cfg, &payment.stripe).await? {
            payment.stripe.cancel_at_period_end = true;
            stopped_renewal = true;
        }
    }
    account.enter_closing(account.state, util::date_after_days(7));
    account.closing_stopped_renewal = stopped_renewal;
    // A closing mailbox leaves its group's list with its closure, so the record
    // does not keep naming a mailbox the seven-day purge will delete. The lapse
    // sweep skips a name the box no longer has, but the two records agree here.
    if let Some(domain) = account.group.clone() {
        if let Some(mut group) = group_record(store, &domain).await? {
            if group
                .accounts
                .iter()
                .any(|mailbox| mailbox == &intent.username)
            {
                group.accounts.retain(|mailbox| mailbox != &intent.username);
                store.write_group_record(&group).await?;
            }
        }
    }
    let closing_until = account.closing_until.clone();
    let prior = account.closing_prior_state;
    let payment = account.payment.clone();
    store
        .update_account(&intent.username, |current| {
            if let Some(account) = current.as_mut() {
                account.enter_closing(
                    prior.unwrap_or(Standing::Active),
                    closing_until.clone().unwrap_or_default(),
                );
                account.payment = payment.clone();
                account.closing_stopped_renewal = stopped_renewal;
            }
            Ok::<(), Transitions>(())
        })
        .await?;
    Ok(Settlement::line(
        "applied",
        application.clone(),
        Some("the account is closing; the deletion runs when the seven days end".to_string()),
    ))
}

/// Apply one `cancel-close` intent: the member's change of mind while the
/// seven-day window is still running. The state goes back to `active`, the
/// window is cleared, and a mailbox that left its group's list when it closed
/// returns to it. The purge is the sweep's and runs on the date, so an intent
/// that arrives after it finds no record and is refused with the reason the
/// member needs.
pub async fn cancel_close(
    cfg: &DrainConfig,
    store: &Store,
    intent: CancelCloseIntent,
) -> Result<Settlement, Transitions> {
    if intent.kind != "cancel-close" {
        return Err(Transitions::Lifecycle(Error::NotCancelCloseIntent {
            kind: intent.kind.clone(),
        }));
    }
    let application = ApplicationRef::account(intent.username.clone());
    let Some(mut account) = store.account(&intent.username).await? else {
        return Ok(Settlement::refused(format!(
            "the account {} has already been deleted, so there is no closure to cancel",
            intent.username
        )));
    };
    // A refund line is the authority only for a closure written before the
    // prior state and flag existed. This release's closures carry both, and an
    // excess refund before the close is not a reason to refuse the cancel.
    if account.closing_prior_state.is_none() {
        if let Some(token) = account
            .payment_state()
            .and_then(|payment| payment.token_ref)
        {
            if !Ledger::open(store).refunds(&token).await?.is_empty() {
                return Ok(Settlement::refused(
                    "the closure was paid out by a refund, so it cannot be cancelled",
                ));
            }
        }
    }
    // A closure that was the call stopping a live card renewal restores it
    // before the account state is written. A failure leaves the closure in
    // place, so the retry repeats the call. A renewal the member had already
    // stopped has `closing_stopped_renewal` false and sends nothing.
    if account.closing_stopped_renewal {
        if let Some(payment) = account.payment.as_mut() {
            if resume_stripe_if_stopped(cfg, &payment.stripe).await? {
                payment.stripe.cancel_at_period_end = false;
            }
        }
    }
    let payment = account.payment.clone();
    // The state machine restores the standing the closure came from and refuses
    // a closure a refund paid out. A caller cannot skip either rule.
    let prior = match account.cancel_close() {
        Ok(prior) => prior,
        Err(e) => {
            return Ok(Settlement::refused(e.to_string()));
        }
    };
    // The closure took the mailbox out of its group's list, so a cancellation
    // puts it back: the group's address keeps delivering to it.
    if let Some(domain) = account.group.clone() {
        if let Some(mut group) = group_record(store, &domain).await? {
            if !group
                .accounts
                .iter()
                .any(|mailbox| mailbox == &intent.username)
            {
                group.accounts.push(intent.username.clone());
                store.write_group_record(&group).await?;
            }
        }
    }
    store
        .update_account(&intent.username, |current| {
            if let Some(account) = current.as_mut() {
                account.state = prior;
                account.closing_until = None;
                account.closing_prior_state = None;
                account.closing_refunded = false;
                account.closing_stopped_renewal = false;
                if let Some(payment) = &payment {
                    account.payment = Some(payment.clone());
                }
            }
            Ok::<(), Transitions>(())
        })
        .await?;
    Ok(Settlement::line(
        "applied",
        application,
        Some(format!(
            "the closure is cancelled; the account is {prior} again"
        )),
    ))
}

/// The settlement a page action files when the account it names has already
/// gone. The file goes with it, because there is nothing left to act on.
fn account_gone(username: &str) -> Settlement {
    Settlement::applied(
        ApplicationRef::account(username.to_string()),
        Some("the account had already gone".to_string()),
    )
}

/// A password change from the account page. The handler had the current
/// password re-entered and checked it through `doveadm auth test`; it files the
/// new one as plaintext, and the drain hashes it here. An intent carrying a
/// `hash` is the old shape and is refused. `set-mail-password.sh` writes the
/// hash as root, which replaces the old hash and makes the old password stop
/// working. Every page session the account holds is deleted in the same
/// transition, so a cookie copied before the change stops opening the account.
pub async fn change_password(
    cfg: &DrainConfig,
    store: &Store,
    intent: ChangePasswordIntent,
) -> Result<Settlement, Transitions> {
    let Some(account) = store.account(&intent.username).await? else {
        return Ok(account_gone(&intent.username));
    };
    // The plaintext is checked and hashed here. It is overwritten before any
    // refusal removes the file, so a refusal leaves neither a file nor a buffer
    // holding it.
    let mut plain = intent.password;
    if let Err(why) = kyriakon_control_core::account::password::validate(&plain) {
        unsafe { plain.as_mut_vec().fill(0) };
        return Ok(Settlement::refused(&why));
    }
    let made = kyriakon_control_core::account::password::make(&plain);
    unsafe { plain.as_mut_vec().fill(0) };
    let hash = match made {
        Ok(hash) if kyriakon_control_core::account::password::is_hash(&hash) => hash,
        Ok(_) => {
            return Ok(Settlement::refused("the password did not hash"));
        }
        Err(e) => {
            return Ok(Settlement::refused(&e));
        }
    };
    let line = format!("{hash}\n");
    run_script_with_stdin(
        cfg,
        "set-mail-password.sh",
        &[&account.username],
        line.as_bytes(),
    )
    .await?;
    // A password change is also the end of every page session: the record is
    // the whole of what a cookie proves, so a cookie copied before the change
    // must not keep the account page open. A new login makes a new record.
    session::close_all(store, &account.username).await?;
    Ok(Settlement::line(
        "applied",
        ApplicationRef::account(account.username.clone()),
        Some(
            "the stored hash is replaced, so the old password no longer authenticates".to_string(),
        ),
    ))
}

/// Add or remove the one upload key that serves sftp and git. Adding writes the
/// key where `provision-member.sh` reads it and rebuilds the member's upload
/// session; removing takes the store's copy and the authorized_keys line away
/// and leaves the published site and the mail alone.
pub async fn upload_key(
    cfg: &DrainConfig,
    store: &Store,
    intent: UploadKeyIntent,
) -> Result<Settlement, Transitions> {
    let Some(mut account) = store.account(&intent.username).await? else {
        return Ok(account_gone(&intent.username));
    };
    let now = util::filed_at();
    match intent.action.as_str() {
        "add" => {
            // A lapsed or suspended account is not sending, and rebuilding its
            // upload session would assign the member class before the
            // provisioner sees the group the lapse emptied: the lapse would be
            // undone while the record still says lapsed. Nothing to rebuild.
            if !matches!(account.state, Standing::Active | Standing::Closing) {
                return Ok(Settlement::refused(
                    "the account is not sending, so its upload session is not rebuilt",
                ));
            }
            if let Err(why) =
                kyriakon_control_core::mail::keycheck::openssh_public_key(&intent.material)
            {
                return Ok(Settlement::refused(format!("the upload key: {why}")));
            }
            let Some(fingerprint) =
                kyriakon_control_core::mail::keycheck::openssh_fingerprint(&intent.material)
            else {
                return Ok(Settlement::refused(
                    "the upload key carries no key material",
                ));
            };
            write_public_key(store, &account.username, &intent.material).await?;
            run_script(cfg, "provision-member.sh", &[&account.username]).await?;
            // The record now holds a key, so the one derivation says which lanes
            // are on. provision-member.sh writes both daemon lanes; a lane the
            // member turned off is not turned back on by adding a key, so it is
            // removed again before the index pass, and the record keeps saying
            // so.
            account.upload_keys = vec![UploadKey {
                fingerprint,
                added_at: now,
            }];
            let (site, capsule) = account.serving();
            if !site {
                run_script(
                    cfg,
                    "provision-member-web.sh",
                    &["--remove", &account.username],
                )
                .await?;
            }
            if !capsule {
                run_script(
                    cfg,
                    "provision-member-capsule.sh",
                    &["--remove", &account.username],
                )
                .await?;
            }
            account.site_served = Some(site);
            account.capsule_served = Some(capsule);
            // A group's site is rooted at its site owner's tree, and the
            // handover leaves that site keyless. The member lanes above build
            // this mailbox's own vhost and know nothing of the group file, so
            // the site owner adding the first key afterwards has to run the
            // three group lanes too: otherwise the vhost keeps the root of the
            // tree the handover replaced, and nothing later corrects it.
            if let Some(domain) = account.group.clone() {
                if let Some(group) = group_record(store, &domain).await? {
                    if group.site_owner == account.username {
                        for lane in [
                            "provision-group-web.sh",
                            "provision-group-capsule.sh",
                            "provision-group-acme.sh",
                        ] {
                            run_script(cfg, lane, &[domain.as_str(), account.username.as_str()])
                                .await?;
                        }
                    }
                }
            }
            // The first key builds the tree and the two daemon files, so the
            // index and the reload are due exactly as they are at approval.
            run_script(cfg, "cron-apply.sh", &["--web"]).await?;
        }
        "remove" => {
            if !account
                .upload_keys
                .iter()
                .any(|key| key.fingerprint == intent.fingerprint)
            {
                return Ok(Settlement::refused("that key is not on the account"));
            }
            store
                .remove("keys", &format!("{}.pub", account.username))
                .await?;
            run_script(cfg, "remove-upload-key.sh", &[&account.username]).await?;
            account.upload_keys.clear();
        }
        other => {
            return Ok(Settlement::refused(format!(
                "{other:?} is not an upload-key action"
            )))
        }
    }
    // Announce the change on every address the account holds, before the record
    // update makes a removal unretriable: a retry after a failed enqueue finds
    // the key still recorded and sends again. The intent's id is part of the
    // notice type, so a later change warns again while a retry of this one stays
    // deduplicated; the subject carries the action and the fingerprint.
    let changed = if intent.action == "add" {
        "added"
    } else {
        "removed"
    };
    let fingerprint = account
        .upload_keys
        .first()
        .map(|key| key.fingerprint.as_str())
        .unwrap_or(intent.fingerprint.as_str());
    let subject =
        format!("The upload key on your kyriakon.net account was {changed} ({fingerprint})");
    let body = format!(
        "The upload key on the kyriakon.net account {} was {changed} from the account \
         page.\n\n\
         Its fingerprint is {fingerprint}.\n\n\
         If you did not make this change, write to admin@kyriakon.net now. A key gives \
         sftp and git access to your published tree and repositories, and one added by \
         someone else keeps working after you sign out.\n",
        account.username
    );
    rotation_notices(
        cfg,
        store,
        &account,
        notice::UPLOAD_KEY_CHANGED,
        &intent.id,
        &subject,
        &body,
    )
    .await?;
    let upload_keys = account.upload_keys.clone();
    let site_served = account.site_served;
    let capsule_served = account.capsule_served;
    store
        .update_account(&account.username, |current| {
            if let Some(account) = current.as_mut() {
                account.upload_keys = upload_keys;
                account.site_served = site_served;
                account.capsule_served = capsule_served;
            }
            Ok::<(), Transitions>(())
        })
        .await?;
    Ok(Settlement::line(
        "applied",
        ApplicationRef::account(account.username.clone()),
        Some(format!("the upload key was {}", intent.action)),
    ))
}

/// Change or clear the contact and recovery address. The address is
/// revalidated here because it becomes a mail header, and the drain's notices
/// read it before they read anything else.
pub async fn set_outside_address(
    store: &Store,
    intent: OutsideAddressIntent,
) -> Result<Settlement, Transitions> {
    let Some(account) = store.account(&intent.username).await? else {
        return Ok(account_gone(&intent.username));
    };
    let address = intent.address.trim();
    let outside = if address.is_empty() {
        None
    } else {
        if let Some(why) = validate::address(address) {
            return Ok(Settlement::refused(format!(
                "the address outside the platform {address:?}: {why}"
            )));
        }
        Some(address.to_string())
    };
    let note = if outside.is_some() {
        "the contact and recovery address is set"
    } else {
        "the contact and recovery address is cleared"
    };
    store
        .update_account(&account.username, |current| {
            if let Some(account) = current.as_mut() {
                account.outside_address = outside;
            }
            Ok::<(), Transitions>(())
        })
        .await?;
    Ok(Settlement::line(
        "applied",
        ApplicationRef::account(account.username.clone()),
        Some(note.to_string()),
    ))
}

/// Turn HTTP or gemini serving on or off. The two are independent: the drain
/// touches only the lane whose boolean changed, and one reload covers both
/// because it is a config write and not a service call.
pub async fn set_serving(
    cfg: &DrainConfig,
    store: &Store,
    intent: ServingIntent,
) -> Result<Settlement, Transitions> {
    let Some(account) = store.account(&intent.username).await? else {
        return Ok(account_gone(&intent.username));
    };
    // A suspended account's lanes are the operator's takedown. The masked
    // serving() makes both read false, so a member ticking a box would look like
    // turning a lane back on; that would republish the vhost the suspension
    // removed. Refuse it and keep the mask for display.
    if account.state == Standing::Suspended && (intent.http || intent.gemini) {
        return Ok(Settlement::refused(
            "a suspended account cannot turn a published lane on; resolve the suspension first",
        ));
    }
    // An unrecorded lane on a hosting member is serving: provision-member.sh
    // wrote it and nobody has turned it off. Comparing the effective value keeps
    // a save from removing a lane the page showed as on.
    let (site, capsule) = account.serving();
    let http_changed = site != intent.http;
    let gemini_changed = capsule != intent.gemini;
    if http_changed {
        if intent.http {
            run_script(cfg, "provision-member-web.sh", &[&account.username]).await?;
        } else {
            run_script(
                cfg,
                "provision-member-web.sh",
                &["--remove", &account.username],
            )
            .await?;
        }
    }
    if gemini_changed {
        if intent.gemini {
            run_script(cfg, "provision-member-capsule.sh", &[&account.username]).await?;
        } else {
            run_script(
                cfg,
                "provision-member-capsule.sh",
                &["--remove", &account.username],
            )
            .await?;
        }
    }
    if http_changed || gemini_changed {
        // Regenerates the two indexes from the files present, checks each
        // daemon and reloads it: one pass for a batch rather than one a lane.
        run_script(cfg, "cron-apply.sh", &["--web"]).await?;
    }
    store
        .update_account(&account.username, |current| {
            if let Some(account) = current.as_mut() {
                account.site_served = Some(intent.http);
                account.capsule_served = Some(intent.gemini);
            }
            Ok::<(), Transitions>(())
        })
        .await?;
    Ok(Settlement::line(
        "applied",
        ApplicationRef::account(account.username.clone()),
        Some(format!(
            "serving is http {} and gemini {}",
            intent.http, intent.gemini
        )),
    ))
}

/// Stop the card subscription's yearly renewal. Stripe's
/// `cancel_at_period_end` runs to the period's end, and the paid-until date on
/// the account is what decides access, so nothing is shortened here.
pub async fn cancel_renewal(
    cfg: &DrainConfig,
    store: &Store,
    intent: CancelRenewalIntent,
) -> Result<Settlement, Transitions> {
    let Some(mut account) = store.account(&intent.username).await? else {
        return Ok(account_gone(&intent.username));
    };
    // A group's subscription is the body's, held on the group's record, so the
    // site owner stops that one and the flag is written there. A mailbox in the
    // group that is not the site owner has nothing to cancel.
    if let Some(domain) = account.group.clone() {
        let Some(mut group) = group_record(store, &domain).await? else {
            return Ok(Settlement::refused(
                "the account has no card subscription to cancel",
            ));
        };
        if group.site_owner != account.username {
            return Ok(Settlement::refused(
                "only the group's site owner can stop its yearly renewal",
            ));
        }
        if group.payment.stripe.subscription.is_none() {
            return Ok(Settlement::refused(
                "the account has no card subscription to cancel",
            ));
        }
        if cancel_stripe_if_active(cfg, &group.payment.stripe).await? {
            group.payment.stripe.cancel_at_period_end = true;
            store.write_group_record(&group).await?;
        }
        return Ok(Settlement::line(
            "applied",
            ApplicationRef::group(group.site_owner.clone(), group.domain.clone()),
            Some("the group's subscription stops renewing at the end of the period".to_string()),
        ));
    }
    let Some(payment) = account.payment.as_mut() else {
        return Ok(Settlement::refused(
            "the account has no card subscription to cancel",
        ));
    };
    if payment.stripe.subscription.is_none() {
        return Ok(Settlement::refused(
            "the account has no card subscription to cancel",
        ));
    }
    if cancel_stripe_if_active(cfg, &payment.stripe).await? {
        store
            .update_account(&account.username, |current| {
                if let Some(account) = current.as_mut() {
                    if let Some(payment) = account.payment.as_mut() {
                        payment.stripe.cancel_at_period_end = true;
                    }
                }
                Ok::<(), Transitions>(())
            })
            .await?;
    }
    Ok(Settlement::line(
        "applied",
        ApplicationRef::account(account.username.clone()),
        Some("the subscription stops renewing at the end of the period".to_string()),
    ))
}

/// Send the account page's one diagnostic message. It goes to the member's own
/// platform address, so delivery encrypts it to the same key as everything else
/// the platform sends them, with the same protected headers. The body names the
/// fingerprint that key was, so a member who can read the message has proved
/// both their client's decryption and its handling of the protected `Subject:`.
pub async fn test_mail(
    cfg: &DrainConfig,
    store: &Store,
    intent: TestMailIntent,
) -> Result<Settlement, Transitions> {
    let Some(account) = store.account(&intent.username).await? else {
        return Ok(account_gone(&intent.username));
    };
    // Delivery encrypts to the fingerprint the record holds; a record without
    // one has nothing to encrypt to, and the handler refuses the same request
    // before it files so the member is told on the page.
    let Some(fingerprint) = account.mail_key.clone() else {
        return Ok(Settlement::refused(
            "the account has no mail key recorded, so delivery has nothing to encrypt to",
        ));
    };
    // The day is the one the handler checked when it filed: the intent's own
    // `filed_at`, not this pass's clock, so a click just before midnight and a
    // drain pass just after it agree on which day's message this is. A file
    // without a stamp falls back to now.
    let stamp = if intent.filed_at.is_empty() {
        util::filed_at()
    } else {
        intent.filed_at.clone()
    };
    let subject = notice::test_mail_subject(stamp.get(..10).unwrap_or(&stamp));
    let to = account.platform_address();
    let body = format!(
        "This is the test message you asked for from your account page. If you can read it, \
         your mail client holds the private key for the mail key delivery uses now:\n\n\
         {fingerprint}\n\n\
         The platform keeps no copy of that private key and cannot read this message itself.\n\n\
         Your client should show the Subject: header as it was written:\n\n\
         Subject: {subject}\n\n\
         If it shows `Subject: ...` instead, the body decrypted but the protected header was \
         not restored: look for a PGP/MIME or protected-headers setting in the client. \
         Nothing about the account changes either way; this message is the whole test.\n"
    );
    let sent = notice::send_account_notice_retryable(
        cfg,
        store,
        &intent.username,
        notice::TEST_MAIL_NOTICE,
        &subject,
        &to,
        &body,
    )
    .await?;
    Ok(Settlement::line(
        "applied",
        ApplicationRef::account(intent.username.clone()),
        Some(if sent {
            "the test message was sent".to_string()
        } else {
            "a test message had already gone today".to_string()
        }),
    ))
}

/// The addresses a notice about this account goes to: the route the mail table
/// currently delivers to its mailbox, and the contact address when the member
/// gave one. A group mailbox's route is read from the table, because its
/// localpart need not be the account name and an alias may have been
/// repointed; a person's is their own platform address. A group mailbox the
/// table no longer delivers to is an error, not an address invented from the
/// login that would silently reach nobody.
fn account_addresses(cfg: &DrainConfig, account: &Account) -> Result<Vec<String>, Transitions> {
    let own = match account.group.as_deref() {
        Some(domain) => delivering_addresses(&cfg.virtuals, domain, &account.username)
            .map_err(Transitions::from)?
            .into_iter()
            .next()
            .ok_or_else(|| {
                Transitions::Lifecycle(Error::NoRoute {
                    owner: account.username.clone(),
                    domain: domain.to_string(),
                })
            })?,
        None => account.platform_address(),
    };
    let mut out = vec![own];
    if let Some(outside) = account.outside_address.as_deref() {
        if out.iter().all(|own| own != outside) {
            out.push(outside.to_string());
        }
    }
    Ok(out)
}

/// One notice to every address the account holds. The record is deduplicated on
/// its type and subject, so the second address takes a type of its own: the
/// confirmation has to reach both channels, and a second copy of the same
/// subject is a different send rather than a retry. The request's own nonce is
/// part of the type too: a retry of one request stays deduplicated, while a
/// cancel followed by a new request for the same key warns again.
async fn rotation_notices(
    cfg: &DrainConfig,
    store: &Store,
    account: &Account,
    notice_type: &str,
    request: &str,
    subject: &str,
    body: &str,
) -> Result<(), Transitions> {
    let addresses = account_addresses(cfg, account)?;
    for (i, to) in addresses.iter().enumerate() {
        let kind = if i == 0 {
            format!("{notice_type}.{request}")
        } else {
            format!("{notice_type}.{request}.outside")
        };
        notice::send_account_notice_retryable(
            cfg,
            store,
            &account.username,
            &kind,
            subject,
            to,
            body,
        )
        .await?;
    }
    Ok(())
}

/// The notice one finished key change owes, with the body that change had.
async fn send_rotation_notice(
    cfg: &DrainConfig,
    store: &Store,
    account: &Account,
    notice: &RotationNotice,
) -> Result<(), Transitions> {
    let (kind, subject, body) = match notice.event {
        RotationEvent::Applied => (
            "rotation.applied",
            format!("Your new mail key is in use ({})", notice.fingerprint),
            format!(
                "The new mail key for {} is in use. Mail arriving from now is encrypted to it, \
                 and mail delivered before it arrived stays readable with the key you held then. \
                 If you did not ask for this, write to admin@kyriakon.net at once.",
                account.username
            ),
        ),
        RotationEvent::Cancelled => (
            "rotation.cancelled",
            format!(
                "Your mail key replacement was cancelled ({})",
                notice.fingerprint
            ),
            "The replacement of your mail key was cancelled. The key in use is unchanged, and \
             mail keeps arriving to it."
                .to_string(),
        ),
        RotationEvent::Refused => (
            "rotation.refused",
            format!(
                "Your mail key replacement was not applied ({})",
                notice.fingerprint
            ),
            format!(
                "The replacement of the mail key for {} was not applied because the key did \
                 not pass the check when its window ended. The key in use is unchanged, and \
                 mail keeps arriving to it. If you still want a new key, request one from your \
                 account page.",
                account.username
            ),
        ),
    };
    rotation_notices(cfg, store, account, kind, &notice.request, &subject, &body).await
}

/// Send every notice a finished key change still owes, and forget them once
/// every address has taken one. The notice record is the per-recipient dedup,
/// so a pass that lost one enqueue re-sends only the addresses that did not take
/// the mail; running this again after the key changed alters nothing.
async fn retry_rotation_notices(
    cfg: &DrainConfig,
    store: &Store,
    account: &mut Account,
) -> Result<(), Transitions> {
    if account.rotation_notices.is_empty() {
        return Ok(());
    }
    let owed = account.rotation_notices.clone();
    for notice in &owed {
        send_rotation_notice(cfg, store, account, notice).await?;
    }
    let username = account.username.clone();
    store
        .update_account(&username, |current| {
            if let Some(account) = current.as_mut() {
                account.rotation_notices.retain(|held| !owed.contains(held));
            }
            Ok::<(), Transitions>(())
        })
        .await?;
    account.rotation_notices.retain(|held| !owed.contains(held));
    Ok(())
}

/// Whether `signature` is a detached signature over `fingerprint` by the key
/// the box delivers with. A scratch homedir holds just that one key, and gpg's
/// `VALIDSIG` must equal the account's recorded fingerprint, so a second primary
/// key in the same block cannot sign as the key in use (#918). `Ok(false)` is a
/// signature that does not verify, and `Err` is gpg failing to run at all.
async fn signed_by_current_key(
    cfg: &DrainConfig,
    key_file: &std::path::Path,
    expected: &str,
    fingerprint: &str,
    signature: &str,
) -> Result<bool, Transitions> {
    Ok(kyriakon_control_core::mail::pgp::verify_detached(
        &cfg.gpg,
        key_file,
        expected,
        fingerprint.as_bytes(),
        signature.as_bytes(),
    )
    .await?)
}

/// The keyring file's one key, or `None` when the file is absent or is not one
/// readable key. An unreadable file is reported with its path; an unparseable
/// one is left for the caller to compare as bytes it does not recognize.
fn installed_key_file(path: &std::path::Path) -> Result<Option<String>, Transitions> {
    match std::fs::read_to_string(path) {
        Ok(material) => Ok(kyriakon_control_core::mail::pgp::fingerprint(&material)),
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(Transitions::Lifecycle(Error::ReadKeyFile {
            path: path.to_path_buf(),
            source,
        })),
    }
}

/// The recorded signed rotation this intent authorized and has not finished,
/// or `None` for a fresh request or a different one. The record is written only
/// after the signature check, so its match on request, material and the two key
/// identities is what lets a retry skip a second check the old key may no
/// longer be able to pass.
fn interrupted_rotation(
    account: &Account,
    intent: &MailKeyIntent,
    fingerprint: &str,
) -> Option<store::Rotation> {
    let rotation = account.rotation.as_ref()?;
    if !rotation.authorized
        || rotation.request.as_deref() != Some(intent.id.as_str())
        || rotation.fingerprint != fingerprint
        || rotation.material != intent.material.trim()
    {
        return None;
    }
    let old_key_matches = match account.mail_key.as_deref() {
        Some(current) => rotation.previous.as_deref() == Some(current),
        None => rotation.previous.is_some(),
    };
    old_key_matches.then_some(rotation.clone())
}
/// What inspecting a pending key at the window's end decided.
enum RotationOutcome {
    /// The key passed the check and was installed.
    Applied,
    /// The key was inspected and definitively refused. Nothing was written: the
    /// working key, the keyring bytes and the account fingerprint are untouched.
    Refused(String),
}

/// Apply a pending rotation: the new key into the keyring delivery reads, the
/// fingerprint onto the account, the window cleared and the notice it owes left
/// on the record for [`retry_rotation_notices`] to send. The published set is
/// not touched here: scripts/publish-mail-key.sh refuses to replace a key
/// already on the default branch, because that is this rotation, so the operator
/// publishes it (the runbook's "Replace a member's key") and is alerted here to
/// do so. scripts/deploy-mail.sh keeps the rotated keyring file until they do.
///
/// The check runs again at the window's end. Its verdict is acted on, not just
/// its fingerprint: a key that was only advisory when the request arrived can be
/// definitively refused now (#1144). A definite refusal returns before any write.
async fn apply_rotation(
    cfg: &DrainConfig,
    store: &Store,
    account: &mut Account,
    rotation: &store::Rotation,
) -> Result<RotationOutcome, Transitions> {
    let checked = kyriakon_control_core::mail::pgp::public_key_async(&rotation.material)
        .await
        .map_err(|e| Transitions::context("the pending mail key", e))?;
    let key =
        kyriakon_control_core::mail::keycheck::mail_key_from_checked(String::new(), "", &checked);
    if let Some(why) = checked.refusal() {
        return Ok(RotationOutcome::Refused(why.to_string()));
    }
    if key.fingerprint != rotation.fingerprint {
        return Err(Transitions::Lifecycle(Error::FingerprintMismatch {
            pending: rotation.fingerprint.clone(),
            read: key.fingerprint.clone(),
        }));
    }
    let keyring =
        kyriakon_control_core::mail::keycheck::keyring_file(&cfg.keyring_dir, &account.username);
    // A signed rotation records the old and new identity before it touches the
    // live file. A retry after a crash reads the file here: the replacement
    // means the write already happened, the recorded old key means it did not,
    // and anything else is someone else's change to leave alone.
    if rotation.authorized {
        let installed = installed_key_file(&keyring)?;
        match installed.as_deref() {
            Some(read) if read == rotation.fingerprint => {}
            Some(read) if Some(read) == rotation.previous.as_deref() => {
                publish_mail_keys(cfg, &account.username, std::slice::from_ref(&key)).await?;
            }
            read => {
                return Err(Transitions::Lifecycle(Error::UnexpectedKeyringFile {
                    path: keyring,
                    previous: rotation.previous.clone().unwrap_or_default(),
                    pending: rotation.fingerprint.clone(),
                    read: read.map(str::to_string),
                }));
            }
        }
    } else {
        publish_mail_keys(cfg, &account.username, std::slice::from_ref(&key)).await?;
    }
    crate::wkd::retire_refreshes(store, &account.username, None).await;
    let username = account.username.clone();
    let fingerprint = rotation.fingerprint.clone();
    // The key change and the notice it owes are one write, so an enqueue that
    // fails after the keyring and the record changed leaves the notice owed
    // rather than lost. The rotation window closes here: the key in use is now
    // the new one, and there is nothing left to cancel.
    let notice = RotationNotice {
        fingerprint: fingerprint.clone(),
        request: rotation.requested_at.clone(),
        event: RotationEvent::Applied,
    };
    store
        .update_account(&username, |current| {
            if let Some(account) = current.as_mut() {
                account.mail_key = Some(fingerprint.clone());
                account.rotation = None;
                account.rotation_notices.push(notice.clone());
            }
            Ok::<(), Transitions>(())
        })
        .await?;
    account.mail_key = Some(fingerprint);
    account.rotation = None;
    account.rotation_notices.push(notice);
    // The published set is the operator's step, and the box keyring and the
    // repository now disagree until they take it. The drift check waits seven
    // days, so say so now rather than make the operator find out then.
    notice::alert(
        cfg,
        "keyring",
        "mail key rotated",
        &format!(
            "{} replaced the mail key the box delivers with. The new fingerprint is {} and \
             the keyring file is {}.",
            account.username,
            rotation.fingerprint,
            keyring.display()
        ),
        &format!(
            "put the new key in keys/{}.asc on main and deploy, as docs/runbook.md \"Replace \
             a member's key\" describes, before scripts/check-keyring-drift.sh's seven-day \
             window ends. scripts/publish-mail-key.sh refuses to replace a key already \
             published, which is this rotation.",
            account.username
        ),
    )
    .await;
    Ok(RotationOutcome::Applied)
}

pub(crate) async fn recovered_refresh(
    store: &Store,
    account: &Account,
    intent: &MailKeyIntent,
) -> Result<Option<(wkd::RefreshState, bool)>, Transitions> {
    let Some(text) = store.wkd_refresh_text(&account.username).await? else {
        return Ok(None);
    };
    let latest: wkd::RefreshState = serde_json::from_str(&text)
        .map_err(|e| Transitions::context("read accepted WKD refresh", e))?;
    let authorized = |state: &wkd::RefreshState| {
        state.request == intent.challenge
            && state.instance == account.created_at
            && state.authorization.as_ref().is_some_and(|proof| {
                proof.intent == intent.id
                    && proof.session_binding == intent.session_binding
                    && proof.signature_digest == wkd::refresh_digest(intent.signature.as_bytes())
            })
    };
    if authorized(&latest) {
        return Ok(Some((latest, true)));
    }
    Ok(latest
        .previous
        .into_iter()
        .find(authorized)
        .map(|state| (state, false)))
}

pub(crate) async fn write_refresh_result(
    store: &Store,
    intent: &MailKeyIntent,
    account: &Account,
    outcome: wkd::RefreshOutcome,
) -> Result<(), Transitions> {
    if wkd::valid_generation(&intent.id) {
        store
            .write_wkd_result(
                &intent.id,
                &wkd::RefreshResult {
                    account: account.username.clone(),
                    instance: account.created_at.clone(),
                    session_binding: intent.session_binding.clone(),
                    delete_after: OffsetDateTime::now_utc().unix_timestamp().max(0) as u64
                        + 2 * session::TTL_HOURS as u64 * 3600,
                    outcome,
                },
            )
            .await?;
    }
    Ok(())
}

async fn complete_refresh(
    store: &Store,
    account: &Account,
    intent: &MailKeyIntent,
    state: wkd::RefreshState,
    latest: bool,
) -> Result<Settlement, Transitions> {
    // The private acceptance is the commit point. Only its exact original
    // filing can finish the status and journal after an interruption.
    if latest
        && account
            .wkd_refresh
            .as_ref()
            .is_none_or(|status| status.request != state.request)
    {
        let status = store::WkdRefreshStatus {
            request: state.request.clone(),
            addresses: state.addresses.clone(),
            accepted_at: state.accepted_at,
            published_generation: None,
        };
        store
            .update_account(&account.username, |current| {
                if let Some(current) = current.as_mut() {
                    current.wkd_refresh = Some(status);
                }
                Ok::<(), Transitions>(())
            })
            .await?;
    }
    write_refresh_result(
        store,
        intent,
        account,
        wkd::RefreshOutcome::Accepted {
            request: state.request.clone(),
            addresses: state.addresses,
        },
    )
    .await?;
    store.remove_wkd_challenge(&state.request).await?;
    Ok(Settlement::applied(
        ApplicationRef::account(account.username.clone()),
        Some("the refresh was accepted; publication follows".to_string()),
    ))
}

async fn apply_wkd_refresh(
    cfg: &DrainConfig,
    store: &Store,
    intent: &MailKeyIntent,
    account: &Account,
) -> Result<Settlement, Transitions> {
    if !wkd::valid_generation(&intent.challenge) || !wkd::detached_signature_form(&intent.signature)
    {
        return Ok(Settlement::refused(
            "submit a signing challenge and one armored detached signature",
        ));
    }
    if let Some((state, latest)) = recovered_refresh(store, account, intent).await? {
        return complete_refresh(store, account, intent, state, latest).await;
    }
    let previous = store
        .wkd_refresh_text(&account.username)
        .await?
        .map(|text| serde_json::from_str::<wkd::RefreshState>(&text))
        .transpose()
        .map_err(|e| Transitions::context("read accepted WKD refresh", e))?;
    if previous.as_ref().is_some_and(|state| {
        state.request == intent.challenge
            || state
                .previous
                .iter()
                .any(|batch| batch.request == intent.challenge)
    }) {
        return Ok(Settlement::refused(
            "the signing challenge was already used; start again",
        ));
    }
    let Some(text) = store.wkd_challenge(&intent.challenge).await? else {
        return Ok(Settlement::refused(
            "the signing challenge has expired or was already used; start again",
        ));
    };
    let Ok(challenge) = serde_json::from_str::<wkd::RefreshChallenge>(&text) else {
        return Ok(Settlement::refused(
            "the signing challenge is not readable; start again",
        ));
    };
    let now = || OffsetDateTime::now_utc().unix_timestamp().max(0) as u64;
    if challenge.version != wkd::REFRESH_VERSION
        || challenge.request != intent.challenge
        || challenge.account != account.username
        || challenge.session_binding != intent.session_binding
        || !session::matches_binding(store, &intent.session, &intent.session_binding).await
        || challenge.expires <= now()
    {
        return Ok(Settlement::refused(
            "the signing challenge is stale or for another session; start again",
        ));
    }
    if account.decision != "approve"
        || account.hold_until.is_some()
        || matches!(account.lifecycle(), AccountState::Held)
        || !account_on_box(cfg, &account.username)?
        || account.created_at != challenge.instance
        || account.mail_key.as_deref() != Some(challenge.primary.as_str())
    {
        return Ok(Settlement::refused(
            "the mailbox or its delivery key changed; start again",
        ));
    }
    if let Some(domain) = account.group.as_deref() {
        let member = store.group(domain).await?.is_some_and(|group| {
            group.domain == domain
                && Some(&group.created_at) == challenge.group_instance.as_ref()
                && group.accounts.contains(&account.username)
        });
        if !member {
            return Ok(Settlement::refused(
                "the group or mailbox binding changed; start again",
            ));
        }
    } else if challenge.group_instance.is_some() {
        return Ok(Settlement::refused(
            "the mailbox binding changed; start again",
        ));
    }
    let table_path = std::path::Path::new(&cfg.virtuals);
    let routes_stamp = wkd::Stamp::of(table_path)
        .map_err(|e| Transitions::context("witness the applied WKD addresses", e))?;
    if routes_stamp.binding() != challenge.routes_binding {
        return Ok(Settlement::refused(
            "the approved routes changed since the challenge was issued; start again",
        ));
    }
    let routes = kyriakon_control_core::mail::table::Table::at(&cfg.virtuals)
        .and_then(|table| table.exact_routes(account.group.as_deref().unwrap_or(wkd::DOMAIN)))
        .map_err(|e| Transitions::context("read the applied WKD addresses", e))?;
    if challenge.addresses.is_empty()
        || !challenge.addresses.windows(2).all(|pair| pair[0] < pair[1])
        || challenge.addresses.iter().any(|address| {
            !routes
                .get(address)
                .and_then(Option::as_deref)
                .is_some_and(|target| {
                    wkd::refresh_route(&account.username, account.group.as_deref(), address, target)
                })
        })
    {
        return Ok(Settlement::refused(
            "choose only addresses still approved for this mailbox; start again",
        ));
    }
    if challenge.export.len() > wkd::MAX_KEY
        || challenge.signing_payload() != challenge.payload
        || wkd::refresh_digest(challenge.export.as_bytes()) != challenge.digest
    {
        return Ok(Settlement::refused(
            "the challenge does not match what was signed; start again",
        ));
    }
    let export = match kyriakon_control_core::mail::pgp::refresh_evidence(
        &challenge.export,
        &challenge.addresses,
    ) {
        Ok(export) => export,
        Err(_) => {
            return Ok(Settlement::refused(
                "submit one public key export; start again",
            ))
        }
    };
    let key_file =
        kyriakon_control_core::mail::keycheck::keyring_file(&cfg.keyring_dir, &account.username);
    let Ok(key_stamp) = wkd::Stamp::of(&key_file) else {
        return Ok(Settlement::refused(
            "the mailbox has no current delivery key",
        ));
    };
    let mut material = String::new();
    wkd::open_regular(&key_file)
        .and_then(|file| {
            file.take(wkd::MAX_KEY as u64 + 1)
                .read_to_string(&mut material)
        })
        .map_err(|e| Transitions::context("read the current WKD delivery key", e))?;
    if kyriakon_control_core::mail::pgp::refresh_export_fingerprint(&material)
        .ok()
        .is_none_or(|fingerprint| !fingerprint.eq_ignore_ascii_case(&challenge.primary))
    {
        return Ok(Settlement::refused(
            "the delivery key is not the key named by the challenge",
        ));
    }
    if !signed_by_current_key(
        cfg,
        &key_file,
        &challenge.primary,
        &challenge.payload,
        &intent.signature,
    )
    .await?
    {
        return Ok(Settlement::refused(
            "the signature does not verify; sign the exact challenge with the key in use",
        ));
    }
    for address in &challenge.addresses {
        match kyriakon_control_core::mail::pgp::refresh_certificate(
            &cfg.gpg,
            &material,
            &export,
            &challenge.primary,
            address,
        )
        .await
        {
            Ok(Some(_)) => {}
            Ok(None) => {
                return Ok(Settlement::refused(format!(
                    "{address} has no valid, unexpired self-certified identity in the export"
                )))
            }
            Err(
                kyriakon_control_core::mail::Error::WkdRefreshSubkeysChanged
                | kyriakon_control_core::mail::Error::WkdRefreshKeyPolicyChanged,
            ) => {
                return Ok(Settlement::refused(
                    "the export changes key validity or encryption material; add only User IDs",
                ));
            }
            Err(e) => return Err(e.into()),
        }
    }
    if challenge.expires <= now() {
        return Ok(Settlement::refused(
            "the signing challenge expired; start again",
        ));
    }
    if wkd::Stamp::of(&key_file).ok().as_ref() != Some(&key_stamp)
        || wkd::Stamp::of(table_path).ok().as_ref() != Some(&routes_stamp)
    {
        return Ok(Settlement::refused(
            "the key or mail routes changed during verification; start again",
        ));
    }
    let mut state = wkd::RefreshState {
        version: wkd::REFRESH_VERSION,
        request: challenge.request,
        primary: challenge.primary,
        instance: challenge.instance,
        addresses: challenge.addresses,
        digest: wkd::refresh_digest(export.as_bytes()),
        export,
        accepted_at: util::filed_at(),
        group_instance: challenge.group_instance,
        authorization: Some(wkd::RefreshAuthorization {
            intent: intent.id.clone(),
            session_binding: intent.session_binding.clone(),
            signature_digest: wkd::refresh_digest(intent.signature.as_bytes()),
        }),
        previous: Vec::new(),
        retired: false,
    };
    if let Some(mut previous) = previous {
        state.previous = std::mem::take(&mut previous.previous);
        state.previous.push(previous);
    }
    let text = serde_json::to_string(&state)
        .map_err(|e| Transitions::context("encode accepted WKD refresh", e))?;
    store.write_wkd_refresh(&account.username, &text).await?;
    complete_refresh(store, account, intent, state, true).await
}

/// Start a mail-key replacement, or cancel one already waiting. A replacement
/// not signed by the current key waits out the window; the sweep below applies
/// it when the window closes, and the page's cancel clears it before then.
pub async fn mail_key(
    cfg: &DrainConfig,
    store: &Store,
    intent: MailKeyIntent,
) -> Result<Settlement, Transitions> {
    let Some(mut account) = store.account(&intent.username).await? else {
        return Ok(account_gone(&intent.username));
    };
    let application = ApplicationRef::account(account.username.clone());
    match intent.action.as_str() {
        "wkd-refresh" => {
            let settlement = apply_wkd_refresh(cfg, store, &intent, &account).await?;
            if let Settlement::Refused { reason, .. } = &settlement {
                write_refresh_result(
                    store,
                    &intent,
                    &account,
                    wkd::RefreshOutcome::Refused(reason.clone()),
                )
                .await?;
            }
            Ok(settlement)
        }
        "cancel" => {
            let Some(cancelled) = account.rotation.as_ref().map(|r| r.fingerprint.clone()) else {
                return Ok(Settlement::line(
                    "applied",
                    application.clone(),
                    Some("no replacement was pending".to_string()),
                ));
            };
            // The window closes and the notice it owes is one write: a failed
            // enqueue leaves the notice owed, and a later pass sends it without
            // reopening a cancellation the member has already made.
            let notice = RotationNotice {
                fingerprint: cancelled.clone(),
                request: intent.id.clone(),
                event: RotationEvent::Cancelled,
            };
            let username = account.username.clone();
            store
                .update_account(&username, |current| {
                    if let Some(account) = current.as_mut() {
                        account.rotation = None;
                        account.rotation_notices.push(notice.clone());
                    }
                    Ok::<(), Transitions>(())
                })
                .await?;
            account.rotation = None;
            account.rotation_notices.push(notice);
            retry_rotation_notices(cfg, store, &mut account).await?;
            Ok(Settlement::line(
                "applied",
                application.clone(),
                Some("the pending replacement was cancelled".to_string()),
            ))
        }
        "replace" => {
            let checked =
                match kyriakon_control_core::mail::pgp::public_key_async(&intent.material).await {
                    Ok(checked) => checked,
                    Err(why) => {
                        return Ok(Settlement::refused(format!("the mail key: {why}")));
                    }
                };
            if let Some(err) = checked.helper_error() {
                kyriakon_control_core::util::report(err, "keygen-check");
            }
            // Signup warns and proceeds because a heuristic refusal turns a
            // guarantee into a support queue. A replacement refuses, because
            // the account already receives mail and a key that stops delivery
            // must not enter the keyring from `/account`. A block the parser
            // could not inspect carries an advisory, not a verdict, so it
            // proceeds like approval's.
            if let Some(why) = checked.refusal() {
                return Ok(Settlement::refused(format!("the mail key: {why}")));
            }
            let Some(fingerprint) = kyriakon_control_core::mail::pgp::fingerprint(&intent.material)
            else {
                return Ok(Settlement::refused("the mail key carries no key packet"));
            };
            let signed = !intent.signature.trim().is_empty();
            // A signed request that was already authorized and recorded, but
            // whose live keyring file changed before the account write landed,
            // is the same request: finish it without asking the old key to sign
            // again, since that file may no longer hold the old key.
            let resumed = interrupted_rotation(&account, &intent, &fingerprint);
            let immediate = signed || resumed.is_some();
            let rotation = match resumed {
                Some(rotation) => rotation,
                None => {
                    if account.mail_key.as_deref() == Some(fingerprint.as_str()) {
                        return Ok(Settlement::refused("that is the key already in use"));
                    }
                    let key_file = kyriakon_control_core::mail::keycheck::keyring_file(
                        &cfg.keyring_dir,
                        &account.username,
                    );
                    let expected = if signed {
                        if !key_file.is_file() {
                            return Ok(Settlement::refused(
                                "the box holds no current key to verify a signature against",
                            ));
                        }
                        let expected = match account.mail_key.as_deref() {
                            Some(fingerprint) if !fingerprint.is_empty() => fingerprint.to_string(),
                            _ => {
                                let material = std::fs::read_to_string(&key_file).map_err(|e| {
                                    Transitions::Lifecycle(Error::ReadKeyFile {
                                        path: key_file.clone(),
                                        source: e,
                                    })
                                })?;
                                match kyriakon_control_core::mail::pgp::inspect_single_cert(
                                    &material,
                                ) {
                                    Ok(cert) => cert.fingerprint,
                                    Err(why) => {
                                        return Ok(Settlement::refused(format!(
                                            "the box's key for {} cannot be read, so the \
                                             signature cannot be checked: {why}",
                                            account.username
                                        )))
                                    }
                                }
                            }
                        };
                        match signed_by_current_key(
                            cfg,
                            &key_file,
                            &expected,
                            &fingerprint,
                            &intent.signature,
                        )
                        .await
                        {
                            Ok(true) => {}
                            Ok(false) => {
                                return Ok(Settlement::refused(
                                    "the signature does not verify against the key in use",
                                ))
                            }
                            Err(e) => return Err(e),
                        }
                        Some(expected)
                    } else {
                        account.mail_key.clone()
                    };
                    let rotation = store::Rotation {
                        fingerprint,
                        material: intent.material.trim().to_string(),
                        requested_at: util::filed_at(),
                        applies_at: (OffsetDateTime::now_utc() + Duration::hours(72))
                            .format(&Rfc3339)
                            .map_err(|e| {
                                Transitions::context("cannot write the window's end", e)
                            })?,
                        request: Some(intent.id.clone()),
                        previous: expected,
                        authorized: signed,
                    };
                    // The record is the durable progress: a signed replacement
                    // writes it before the live keyring file changes, so an
                    // interrupted run can finish this request instead of finding
                    // a new file and no authorization to explain it.
                    let username = account.username.clone();
                    let pending = rotation.clone();
                    store
                        .update_account(&username, |current| {
                            if let Some(account) = current.as_mut() {
                                account.rotation = Some(pending.clone());
                            }
                            Ok::<(), Transitions>(())
                        })
                        .await?;
                    rotation
                }
            };
            account.rotation = Some(rotation.clone());
            if immediate {
                if let RotationOutcome::Refused(why) =
                    apply_rotation(cfg, store, &mut account, &rotation).await?
                {
                    // The request persisted this rotation before applying it. A
                    // definitive refusal changes no key, so clear the pending
                    // record rather than retry it for the window.
                    let username = account.username.clone();
                    store
                        .update_account(&username, |current| {
                            if let Some(account) = current.as_mut() {
                                account.rotation = None;
                            }
                            Ok::<(), Transitions>(())
                        })
                        .await?;
                    account.rotation = None;
                    return Ok(Settlement::refused(format!("the mail key: {why}")));
                }
                retry_rotation_notices(cfg, store, &mut account).await?;
            } else {
                let body = format!(
                    "You asked to replace the mail key for {}. If you did make this request, \
                     nothing else is needed: the new key applies at {} and mail arriving after \
                     that is encrypted to it. If you did not, open your account page and cancel \
                     the replacement before then.",
                    account.username, rotation.applies_at
                );
                rotation_notices(
                    cfg,
                    store,
                    &account,
                    "rotation.pending",
                    &intent.id,
                    &format!(
                        "Confirm the replacement of your mail key ({})",
                        rotation.fingerprint
                    ),
                    &body,
                )
                .await?;
            }
            Ok(Settlement::line(
                "applied",
                application.clone(),
                Some(
                    (if immediate {
                        "the replacement was signed by the current key and applied at once"
                    } else {
                        "the replacement waits out the 72-hour window"
                    })
                    .to_string(),
                ),
            ))
        }
        other => Ok(Settlement::refused(format!(
            "{other:?} is not a mail-key action"
        ))),
    }
}

/// Apply every mail-key replacement whose 72 hours have run out, and send the
/// notices a change that already applied still owes. The record's own `rotation`
/// is the dedup for the key change: applying it clears the field, so a pass that
/// finds nothing pending changes no key. The notice it leaves is the dedup for
/// the mail, sent until every address has it.
pub async fn mail_key_rotations(
    cfg: &DrainConfig,
    store: &Store,
    journal: &Journal,
) -> Result<(), Transitions> {
    for username in store.list("accounts").await? {
        let Some(mut account) = sweep_account(cfg, store, journal, &username).await else {
            continue;
        };
        // One account's failure is reported and skipped, so an unreadable
        // window or an unwritable keyring cannot stop another account's
        // rotation or the sweeps after this one. The journal keeps "applying",
        // so the next pass retries the same rotation.
        let outcome: Result<(), Transitions> = async {
            let Some(rotation) = account.rotation.clone() else {
                return Ok(());
            };
            let applies = OffsetDateTime::parse(&rotation.applies_at, &Rfc3339).map_err(|e| {
                Transitions::Lifecycle(Error::RotationWindowUnparseable {
                    username: username.to_string(),
                    source: e,
                })
            })?;
            if OffsetDateTime::now_utc() < applies {
                return Ok(());
            }
            let id = format!("rotation-{}", rotation.fingerprint);
            let application = ApplicationRef::account(username.clone());
            if !journal.has(&id, "applying") {
                write_journal(
                    store,
                    journal,
                    &cfg.release,
                    &id,
                    "rotation",
                    &application,
                    "applying",
                    Some("the pending mail key's window has ended"),
                )
                .await?;
            }
            match apply_rotation(cfg, store, &mut account, &rotation).await? {
                RotationOutcome::Applied => {
                    write_journal(
                        store,
                        journal,
                        &cfg.release,
                        &id,
                        "rotation",
                        &application,
                        "applied",
                        Some("the new mail key is in the keyring"),
                    )
                    .await?;
                }
                RotationOutcome::Refused(why) => {
                    // A refusal is terminal: record it, then clear the
                    // pending replacement in the same account write that
                    // leaves the notice owed, so a failed enqueue retries
                    // from the next pass. The working key and its keyring
                    // bytes stay as they were, because this returned before
                    // any key write.
                    write_journal(
                        store,
                        journal,
                        &cfg.release,
                        &id,
                        "rotation",
                        &application,
                        "refused",
                        Some(&format!(
                            "the pending mail key was refused when its window ended: {why}"
                        )),
                    )
                    .await?;
                    let notice = RotationNotice {
                        fingerprint: rotation.fingerprint.clone(),
                        request: rotation.requested_at.clone(),
                        event: RotationEvent::Refused,
                    };
                    let username = account.username.clone();
                    store
                        .update_account(&username, |current| {
                            if let Some(account) = current.as_mut() {
                                account.rotation = None;
                                account.rotation_notices.push(notice.clone());
                            }
                            Ok::<(), Transitions>(())
                        })
                        .await?;
                    account.rotation = None;
                    account.rotation_notices.push(notice);
                }
            }
            Ok(())
        }
        .await;
        if let Err(e) = outcome {
            report_record(cfg, store, journal, "account", &username, &e).await;
        }
        // A notice this change or an earlier completion owes is sent here,
        // whether or not this pass changed a key. A sendmail failure is printed
        // and left owed for the next pass: one address that will not take mail
        // must not hold up the sweeps after this one.
        if let Err(e) = retry_rotation_notices(cfg, store, &mut account).await {
            e.report(&format!("the rotation notice for {username}"));
        }
    }
    Ok(())
}

/// How often a group's published records are looked at. The drain runs every
/// minute, and a DNS query per group per minute is noise on the resolver and on
/// the body's authority: six hours notices an outage the same day and is far
/// inside the certificate queue's patience.
const DNS_CHECK_HOURS: i64 = 6;

/// Watch every group's zone for records that have stopped resolving.
///
/// The platform does not host a body's zone and cannot repair it. This sweep is
/// the whole of what it can do: a query, one notice to the DNS contact the
/// application gave or the accountable address otherwise, and a state file so
/// one outage is one mail rather than one per pass. It writes nothing outside
/// `groups/<domain>/dns-check.json`; the group record and the body's zone are
/// untouched.
pub async fn check_group_dns(
    cfg: &DrainConfig,
    store: &Store,
    journal: &Journal,
) -> Result<(), Transitions> {
    let values = dns::Values::from(cfg);
    if let Err(e) = values.check() {
        // The approval already refuses a placeholder; a box that has one has no
        // published values to watch, and that is not a reason to hold the pass.
        Transitions::from(e).report("the DNS values");
        return Ok(());
    }
    let now = OffsetDateTime::now_utc();
    for name in store.list("groups").await? {
        if name.starts_with('.') {
            continue;
        }
        let Some(group) = sweep_group(cfg, store, journal, &name).await else {
            continue;
        };
        // One group's bad record, failed write or refused notice is reported
        // and skipped: the other groups are still watched and the pass goes on.
        if let Err(e) = check_one_group(cfg, store, &values, &group, now).await {
            e.report(&format!("watching {}", group.domain));
        }
    }
    Ok(())
}

/// One group's due check and, on an outage, its one notice.
async fn check_one_group(
    cfg: &DrainConfig,
    store: &Store,
    values: &dns::Values,
    group: &GroupRecord,
    now: OffsetDateTime,
) -> Result<(), Transitions> {
    let state: Option<Value> = store
        .dns_check_text(&group.domain)
        .await?
        .and_then(|t| serde_json::from_str(&t).ok());
    let checked_at = state
        .as_ref()
        .and_then(|s| s.get("checked_at"))
        .and_then(Value::as_str)
        .and_then(|t| OffsetDateTime::parse(t, &Rfc3339).ok());
    let was_broken = state
        .as_ref()
        .and_then(|s| s.get("broken"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let notified = state
        .as_ref()
        .and_then(|s| s.get("notified"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    // A broken zone whose notice has not gone yet is retried on the next pass,
    // not six hours later: the state is written before the send so a crash
    // cannot lose the outage, and the notice itself is deduplicated.
    let pending = was_broken && !notified;
    if !pending && checked_at.is_some_and(|at| now - at < Duration::hours(DNS_CHECK_HOURS)) {
        return Ok(());
    }

    let broken = dns_broken(cfg, values, &group.domain).await?;
    let checked = util::filed_at();
    if !broken {
        write_dns_state(store, &group.domain, &checked, false, None, false).await?;
        return Ok(());
    }
    let outage = state
        .as_ref()
        .and_then(|s| s.get("outage"))
        .and_then(Value::as_str)
        .map(str::to_string)
        .unwrap_or_else(|| checked.clone());
    if !notified {
        // The outage is recorded before the message, so a crash between the two
        // retries the same subject and `notices.jsonl` suppresses the duplicate;
        // the state is the second write that closes it.
        write_dns_state(store, &group.domain, &checked, true, Some(&outage), false).await?;
        let to = dns_contact(store, group).await?;
        let subject = format!(
            "The DNS records for {} are not resolving ({outage})",
            group.domain
        );
        let body = format!(
            "One or more of the records in {domain}'s zone that the platform watches no \
             longer resolve. If the MX, A or AAAA row is the one missing, mail to {domain} \
             stops arriving and the website's certificate cannot renew.\n\n\
             The platform does not host the zone, cannot set a reverse record for it, \
             and cannot change it. Restore the MX, A, AAAA, SPF, DKIM and DMARC records \
             your approval email lists at your own DNS provider, and they will be \
             observed again on the next check. This notice is sent once per outage.\n",
            domain = group.domain
        );
        notice::send_account_notice_retryable(
            cfg,
            store,
            &group.site_owner,
            "dns.broken",
            &subject,
            &to,
            &body,
        )
        .await?;
    }
    write_dns_state(store, &group.domain, &checked, true, Some(&outage), true).await
}

/// One `groups/<domain>/dns-check.json`. `outage` is the moment the current
/// outage was first seen, and stays fixed across its retries so the notice's
/// subject is the same one each time.
async fn write_dns_state(
    store: &Store,
    domain: &str,
    checked_at: &str,
    broken: bool,
    outage: Option<&str>,
    notified: bool,
) -> Result<(), Transitions> {
    let bytes = serde_json::to_vec_pretty(&json!({
        "version": 1,
        "checked_at": checked_at,
        "broken": broken,
        "outage": outage,
        "notified": notified,
    }))
    .map_err(|source| Transitions::Json {
        context: "encode the DNS check state",
        source,
    })?;
    store
        .write_record(&format!("groups/{domain}"), "dns-check.json", &bytes)
        .await
        .map_err(Transitions::from)
}

/// Whether any row the recipe names has stopped resolving, or a TXT answer no
/// longer carries the marker that says it is the record the recipe asks for.
/// The resolver is a configured command so the acceptance test never touches the
/// network; it is read-only by construction and the body's zone is not a file
/// this box can write.
async fn dns_broken(
    cfg: &DrainConfig,
    values: &dns::Values,
    domain: &str,
) -> Result<bool, Transitions> {
    // The checks come from the recipe itself, so a row added to it (or a
    // rotated selector) is watched without a second list to edit.
    let recipe = dns::recipe(domain, values);
    for row in &recipe.rows {
        let names = match row.name.as_str() {
            "@" => vec![domain.to_string()],
            "@ and www" => vec![domain.to_string(), format!("www.{domain}")],
            name => vec![format!("{name}.{domain}")],
        };
        // A TXT row is matched by its leading tag ("v=spf1", "v=DKIM1;", ...),
        // so an unrelated string at the same name is not the record.
        let marker = (row.record_type == "TXT")
            .then(|| row.value.split_whitespace().next())
            .flatten();
        for name in names {
            // The options go after the name so a caller's own resolver stub can
            // read the type and name positionally; `+time`/`+tries` bound a
            // resolver that is not answering.
            let out = Command::new(&cfg.resolver)
                .args([
                    "+short",
                    row.record_type,
                    name.as_str(),
                    "+time=2",
                    "+tries=1",
                ])
                .output()
                .await
                .map_err(|e| {
                    Transitions::Lifecycle(Error::RunResolver {
                        resolver: cfg.resolver.clone(),
                        source: e,
                    })
                })?;
            if !out.status.success() {
                // No answer is not the body's zone being broken: dig exits
                // non-zero when it could not reach a server, and a name that
                // does not resolve answers successfully with nothing. Only the
                // second is an outage, so this is the platform's own failure.
                return Err(Transitions::Lifecycle(Error::ResolverUnavailable {
                    resolver: cfg.resolver.clone(),
                    name: name.clone(),
                    record_type: row.record_type.to_string(),
                    stderr: String::from_utf8_lossy(&out.stderr).trim().to_string(),
                }));
            }
            let answer = String::from_utf8_lossy(&out.stdout);
            let answer = answer.trim();
            if answer.is_empty() {
                return Ok(true);
            }
            if marker.is_some_and(|m| !answer.contains(m)) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Who a broken-DNS notice goes to: the contact the community block gave, kept
/// in the mailbox's retained application copy, and the accountable address
/// otherwise. The copy is inside the ninety-day purge, so an application already
/// cleared falls back rather than failing the sweep.
pub(super) async fn dns_contact(store: &Store, group: &GroupRecord) -> Result<String, Transitions> {
    let copy: Option<Value> = store
        .account_application_text(&group.site_owner)
        .await?
        .and_then(|text| serde_json::from_str(&text).ok());
    if let Some(copy) = &copy {
        if let Some(contact) = copy
            .pointer("/answers/body_dns_contact")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|c| !c.is_empty())
        {
            if validate::address(contact).is_none() {
                return Ok(contact.to_string());
            }
        }
        if let Some(address) = copy
            .get("outside_address")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|a| !a.is_empty())
        {
            if validate::address(address).is_none() {
                return Ok(address.to_string());
            }
        }
    }
    // The accountable fallback: the mailbox that owns the group's site, at the
    // body's own domain. Unlike the person path's `username@kyriakon.net`, this
    // is an address the platform actually delivers.
    Ok(group_mailbox(group))
}

/// How often the space-used sweep runs, in hours. It reads the filesystem
/// quota with `repquota`, which is a whole-filesystem report rather than one
/// account's read, so doing it every minute would be one process a minute for a
/// number that moves slowly. The same due-gated shape as the DNS sweep, on a
/// state file of its own.
const QUOTA_CHECK_HOURS: i64 = 1;

/// Record each account's used space from the filesystem quota. The account page
/// shows it against the 5 GB soft and 5.5 GB hard allowance, and the handler
/// cannot read the quota: repquota needs root. The output is column-aligned
/// text, so the parse is narrow and a report it cannot read changes nothing;
/// a filesystem with quotas off prints nothing and is the same no-op, which is
/// the state the research found on the box before quotas were enabled.
pub async fn refresh_space_used(
    cfg: &DrainConfig,
    store: &Store,
    journal: &Journal,
) -> Result<(), Transitions> {
    // A pass with no accounts has nothing to record, so it writes neither the
    // report nor the state. That keeps a store that has never been provisioned
    // byte-identical across a pass, which the sweep tests rely on.
    if store.list("accounts").await?.is_empty() {
        return Ok(());
    }
    let now = OffsetDateTime::now_utc();
    let state: Option<Value> = store
        .quota_check_text()
        .await?
        .and_then(|text| serde_json::from_str(&text).ok());
    let checked_at = state
        .as_ref()
        .and_then(|s| s.get("checked_at"))
        .and_then(Value::as_str)
        .and_then(|stamp| OffsetDateTime::parse(stamp, &Rfc3339).ok());
    if checked_at.is_some_and(|at| now - at < Duration::hours(QUOTA_CHECK_HOURS)) {
        return Ok(());
    }

    let report = match Command::new(&cfg.repquota)
        .arg("-u")
        .arg(&cfg.quota_mount)
        .output()
        .await
    {
        Ok(out) => out,
        Err(e) => {
            // No repquota on this box, or no permission: the same no-op the
            // other sweeps take, and the state still moves so the error is not
            // printed every minute.
            Transitions::Lifecycle(Error::ReadQuota {
                repquota: cfg.repquota.clone(),
                source: e,
            })
            .report("the quota report");
            write_quota_state(store).await?;
            return Ok(());
        }
    };
    if !report.status.success() {
        Transitions::Lifecycle(Error::QuotaExited {
            repquota: cfg.repquota.clone(),
            status: report.status,
        })
        .report("the quota report");
        write_quota_state(store).await?;
        return Ok(());
    }

    let usage = parse_repquota(&String::from_utf8_lossy(&report.stdout));
    let mut recorded: HashSet<String> = HashSet::new();
    for (username, used_kb) in &usage {
        let Some(mut account) = sweep_account(cfg, store, journal, username).await else {
            // A uid with no account record is somebody else's, and this sweep
            // writes nothing about it.
            continue;
        };
        let bytes = used_kb.saturating_mul(1024);
        if account.space_used == Some(bytes) {
            recorded.insert(username.clone());
            continue;
        }
        account.space_used = Some(bytes);
        match store
            .update_account(username, |current| {
                if let Some(account) = current.as_mut() {
                    account.space_used = Some(bytes);
                }
                Ok::<(), Transitions>(())
            })
            .await
        {
            Ok(()) => {
                recorded.insert(username.clone());
            }
            Err(e) => e.report(&format!("recording {username}'s quota")),
        }
    }

    // The group's figure is the sum of its mailboxes' used bytes, computed from
    // the accounts this pass just read. A group none of whose accounts appeared
    // in the report is left alone: an empty or unrelated report must not write a
    // zero over a real figure.
    for name in store.list("groups").await? {
        // One bad group record is reported and skipped: the other groups, and
        // the sweeps after this one, still run.
        let Some(mut group) = sweep_group(cfg, store, journal, &name).await else {
            continue;
        };
        if !group
            .accounts
            .iter()
            .any(|mailbox| recorded.contains(mailbox))
        {
            continue;
        }
        let mut total = 0u64;
        let mut seen = false;
        let mut readable = true;
        for mailbox in &group.accounts {
            match store.account(mailbox).await {
                Ok(Some(account)) => {
                    total = total.saturating_add(account.space_used.unwrap_or(0));
                    seen = true;
                }
                Ok(None) => {}
                Err(e) => {
                    report_record(
                        cfg,
                        store,
                        journal,
                        "account",
                        mailbox,
                        &Transitions::from(e),
                    )
                    .await;
                    readable = false;
                    break;
                }
            }
        }
        // A mailbox that could not be read leaves the sum incomplete, so the
        // group keeps its last figure rather than recording a wrong one.
        if !readable || !seen || group.space_used == Some(total) {
            continue;
        }
        group.space_used = Some(total);
        if let Err(e) = store.write_group_record(&group).await {
            e.report(&format!("recording {name}'s quota"));
        }
    }
    write_quota_state(store).await
}

/// One OpenBSD `repquota -u` report as `(username, used KB)`.
///
/// The table is two header lines and then one row per uid:
///
///```text
///                        KByte limits               File limits
///User            used    soft    hard  grace    used  soft  hard  grace
///alice             --    1024 5242880 5767168        --    10     0     0
///```
///
/// The two characters after the name are the block and inode over-soft-limit
/// flags, written with no space between them. A name that fills the ten-column
/// field carries them with no separating space, so the pair is recognised at
/// the end of the first token before the name and the used figure are read. A
/// report of another shape (`quota -v`'s `Disk quotas for user` blocks, an empty
/// table, `***` verbose lines) yields nothing rather than a guess.
pub fn parse_repquota(report: &str) -> Vec<(String, u64)> {
    let mut out = Vec::new();
    for line in report.lines() {
        let text = line.trim();
        if text.is_empty()
            || text.starts_with("KByte")
            || text.starts_with("User ")
            || text.starts_with("***")
        {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        let Some(first) = fields.first() else {
            continue;
        };
        let (name, next) = if first.len() > 2 && over_limit_flags(&first[first.len() - 2..]) {
            (&first[..first.len() - 2], 1)
        } else if fields.len() > 2 && over_limit_flags(fields[1]) {
            (*first, 2)
        } else {
            continue;
        };
        if name.is_empty() {
            continue;
        }
        if let Some(used) = fields.get(next).and_then(|field| field.parse::<u64>().ok()) {
            out.push((name.to_string(), used));
        }
    }
    out
}

/// The two over-limit markers `repquota` prints before the used figure.
fn over_limit_flags(field: &str) -> bool {
    field.len() == 2 && field.bytes().all(|b| b == b'+' || b == b'-')
}

/// The sweep's own due stamp, root-only at the store root. It carries the time
/// alone: the figures are on the accounts, where the page reads them.
async fn write_quota_state(store: &Store) -> Result<(), Transitions> {
    let state = json!({ "version": 1, "checked_at": util::filed_at() });
    let bytes = serde_json::to_vec_pretty(&state).map_err(|source| Transitions::Json {
        context: "encode the quota state",
        source,
    })?;
    store
        .write_record("", "quota-check.json", &bytes)
        .await
        .map_err(Transitions::from)
}

/// The yearly note to an account approved without charge: nothing is due, and
/// the paid path is there if circumstances have changed. It falls due on the
/// creation anniversary, at most once a year, and the subject carries the year
/// because a notice is deduplicated on its type and subject. A group mailbox is
/// skipped: the group holds the payment, and a body's free permanence is the
/// own-domain tier's own question.
pub async fn free_anniversaries(
    cfg: &DrainConfig,
    store: &Store,
    journal: &Journal,
) -> Result<(), Transitions> {
    let today = OffsetDateTime::now_utc().date();
    for username in store.list("accounts").await? {
        let Some(account) = sweep_account(cfg, store, journal, &username).await else {
            continue;
        };
        if !account.is_free() {
            continue;
        }
        let Ok(created) = OffsetDateTime::parse(&account.created_at, &Rfc3339) else {
            continue;
        };
        let created = created.date();
        // The first note falls due on the first anniversary, never at approval.
        if today.year() <= created.year() {
            continue;
        }
        let Some(due) = util::anniversary(created, today.year()) else {
            continue;
        };
        if today < due {
            continue;
        }
        // The address the approval used: the one outside the platform, or the
        // member's mailbox. It was validated before it was written, and is
        // validated again here because it is about to become a mail header.
        let to = account.notice_address();
        let subject = format!(
            "Your kyriakon.net account is free for another year ({})",
            due.year()
        );
        let body = format!(
            "Nothing is due for {username} this year.\n\n\
             The account was approved without charge, so there is no payment window and\n\
             no sum to send, and the account does not lapse. It carries the same 5 GB\n\
             allowance and the same acceptable use policy as any other account.\n\n\
             The paid path is there if circumstances have changed: write to\n\
             admin@kyriakon.net and we will send the payment instructions. There is\n\
             nothing to prove.\n"
        );
        // One account's refused notice is reported and skipped, the way the DNS
        // sweep treats one group's: it must not stop the pass's mail spool or
        // the DNS check behind it.
        if let Err(e) = notice::send_account_notice_retryable(
            cfg,
            store,
            &username,
            "free.anniversary",
            &subject,
            &to,
            &body,
        )
        .await
        {
            Transitions::from(e).report(&format!("the free anniversary note for {username}"));
        }
    }
    Ok(())
}

/// The thirty-day note before a prepaid membership runs out. A card account is
/// skipped: Stripe's subscription sends its own upcoming-invoice reminder, and
/// the platform has no second copy to add. The notice falls due on the account's
/// own `paid_until - 30`, at most once per date because the subject carries it.
/// Only an active account is reminded; one already lapsed is the grace sweep's.
pub async fn prepaid_renewals(
    cfg: &DrainConfig,
    store: &Store,
    journal: &Journal,
) -> Result<(), Transitions> {
    let today = OffsetDateTime::now_utc().date();
    for username in store.list("accounts").await? {
        let Some(account) = sweep_account(cfg, store, journal, &username).await else {
            continue;
        };
        if account.state != Standing::Active || account.group.is_some() {
            continue;
        }
        let Some(payment) = account.payment_state() else {
            continue;
        };
        let Some(paid_until) = payment.paid_until.as_deref() else {
            continue;
        };
        let rail = payment.rail.as_deref().unwrap_or(&account.rail);
        if rail == "card" {
            continue;
        }
        // A paid-until date is written as a day by a credit and as a timestamp
        // by the card rail, so only its date part is read.
        let Some(until) = util::parse_date(paid_until.get(..10).unwrap_or(paid_until)) else {
            continue;
        };
        if today < until - Duration::days(30) || today >= until {
            continue;
        }
        // What is still owed: a held overpayment is spent before the member is
        // asked for the price again.
        let amount = match (util::pence(&cfg.price_gbp), payment.balance_gbp.as_deref()) {
            (Ok(price), Some(balance)) => util::pence(balance)
                .map(|balance| util::gbp((price - balance).max(0)))
                .unwrap_or_else(|_| cfg.price_gbp.clone()),
            _ => cfg.price_gbp.clone(),
        };
        // The rail's own words, so a cash-in-hand member is not told to post an
        // envelope and a Monero member sees the same instructions as the page.
        let how = rail_instructions(
            rail,
            &cfg.postal_address,
            None,
            payment.monero.as_ref(),
            &amount,
        )
        .join("\n");
        let token = payment.token_ref.as_deref().unwrap_or("");
        let to = account.notice_address();
        let subject = format!("Your kyriakon.net membership runs out on {paid_until} ({username})");
        let body = format!(
            "The membership for {username} is paid until {paid_until}.\n\n\
             To renew it for another year, send GBP {amount}:\n\n{how}\n\n\
             Your payment reference is {token}.\n\n\
             Nothing is deleted when the date passes. Write to admin@kyriakon.net to\n\
             arrange the renewal or if you have already sent the money; the renewal is\n\
             handled by the operator, and no automatic deletion runs from this date.\n"
        );
        if let Err(e) = notice::send_account_notice_retryable(
            cfg,
            store,
            &username,
            "prepaid.renewal",
            &subject,
            &to,
            &body,
        )
        .await
        {
            Transitions::from(e).report(&format!("the renewal note for {username}"));
        }
    }

    // The groups' own thirty-day note, once for the body. A card group is
    // Stripe's to remind, and a free group has no date to run out.
    for domain in store.list("groups").await? {
        let group = match group_record(store, &domain).await {
            Ok(Some(group)) => group,
            Ok(None) => continue,
            Err(e) => {
                e.report(&format!("reading {domain}'s renewal"));
                continue;
            }
        };
        if group.payment.no_charge || group.payment.rail == "card" {
            continue;
        }
        let Some(paid_until) = group.payment.paid_until.as_deref() else {
            continue;
        };
        let Some(until) = util::parse_date(paid_until.get(..10).unwrap_or(paid_until)) else {
            continue;
        };
        if today < until - Duration::days(30) || today >= until {
            continue;
        }
        let token = group.payment.token_ref.as_deref().unwrap_or("");
        let price = cfg.group_price_gbp.as_str();
        let subject = format!("Your kyriakon.net group for {domain} runs out on {paid_until}");
        let body = format!(
            "The membership for {domain} is paid until {paid_until}, and covers every\n\
             mailbox in the group.\n\n\
             To renew it for another year, send GBP {price} for the whole group. Your\n\
             payment reference is {token}.\n\n\
             Nothing is deleted when the date passes. Write to admin@kyriakon.net to\n\
             arrange the renewal or if you have already sent the money; the renewal is\n\
             handled by the operator, and no automatic deletion runs from this date.\n"
        );
        let to = match dns_contact(store, &group).await {
            Ok(to) => to,
            Err(e) => {
                e.report(&format!("the renewal note for {domain}"));
                continue;
            }
        };
        if let Err(e) = notice::send_account_notice_retryable(
            cfg,
            store,
            &group.site_owner,
            "group.renewal",
            &subject,
            &to,
            &body,
        )
        .await
        {
            Transitions::from(e).report(&format!("the renewal note for {domain}"));
        }
    }
    Ok(())
}

/// One released username: the end of its hold and, where the hold recorded it,
/// the deleted account's application status token.
struct Released {
    username: String,
    until: OffsetDateTime,
    token: Option<String>,
}

impl Released {
    /// Whether a journal line belongs to this released account.
    ///
    /// The account's own lines carry its application token, or no token where
    /// the transition is account-scoped. A line naming the same username with
    /// another applicant's token is that applicant's record and is kept. A hold
    /// written before the token was recorded is completed from the account's
    /// application copy where it survives, and where it does not every
    /// token-bearing line is kept rather than guessed at.
    fn owns(&self, entry: &store::JournalLine) -> bool {
        let own_id = entry.intent == format!("account:{}", self.username)
            || entry
                .intent
                .strip_prefix(&format!("delete-{}-", self.username))
                .is_some_and(|created| OffsetDateTime::parse(created, &Rfc3339).is_ok())
            || self.token.as_ref().is_some_and(|token| {
                entry.intent == format!("purge-{token}")
                    || entry.intent == format!("application:{token}")
            });
        let own_line = entry.application.username == self.username
            && match (
                entry.application.status_token.as_deref(),
                self.token.as_deref(),
            ) {
                (None, _) => true,
                (Some(token), Some(hold)) => token == hold,
                (Some(_), None) => false,
            };
        // A line written after the hold ended belongs to a later account that
        // reused the released name, or to a delayed retry this prune leaves for
        // a later pass rather than risk another account's record.
        let inside = OffsetDateTime::parse(&entry.at, &Rfc3339).is_ok_and(|at| at < self.until);
        inside && (own_id || own_line)
    }
}

/// Release every username hold whose ninety days have run, and the journal
/// lines that account owns with it. Run once per drain pass, last, so no append
/// after the rewrite reads the loaded index's stale line positions.
///
/// The hold records the account's application token at deletion, so an
/// applicant who asks for the still-held name keeps their own lines even though
/// the username matches. A hold that cannot be read is left alone: releasing a
/// name the platform cannot see the end of is worse than keeping it.
pub async fn holds_sweep(store: &Store) -> Result<(), Transitions> {
    let now = OffsetDateTime::now_utc();
    let mut expired: Vec<Released> = Vec::new();
    for name in store.list("holds").await? {
        let Some(username) = name.strip_suffix(".json") else {
            continue;
        };
        let value = match store.hold(username).await {
            Ok(Some(value)) => value,
            Ok(None) => continue,
            Err(e) => {
                e.report(&format!("reading {username}'s hold"));
                continue;
            }
        };
        let Some(until) = value.get("until").and_then(Value::as_str) else {
            continue;
        };
        let Ok(at) = OffsetDateTime::parse(until, &Rfc3339) else {
            continue;
        };
        if at > now {
            continue;
        }
        let token = match value
            .get("token")
            .and_then(Value::as_str)
            .filter(|token| !token.is_empty())
        {
            Some(token) => Some(token.to_string()),
            // A hold written before the token was recorded is completed from
            // the account's application copy where it still exists. Where that
            // copy is gone, its token-bearing lines are kept rather than
            // guessed at, which is the exception the notice names.
            None => application_token(store, username).await,
        };
        expired.push(Released {
            username: username.to_string(),
            until: at,
            token,
        });
    }
    if expired.is_empty() {
        return Ok(());
    }

    // The lines go before the hold files: a crash between the two then leaves a
    // hold the next pass retries, never journal lines with no hold left to
    // release them.
    {
        let log = store.log("journal.jsonl");
        let _guard = log.lock().await?;
        let mut kept = String::new();
        let mut dropped = false;
        for line in log.raw_lines().await? {
            let named = serde_json::from_str::<store::JournalLine>(&line)
                .ok()
                .is_some_and(|entry| expired.iter().any(|hold| hold.owns(&entry)));
            if named {
                dropped = true;
                continue;
            }
            kept.push_str(&line);
            kept.push('\n');
        }
        if dropped {
            store.rewrite_log("journal.jsonl", kept.as_bytes()).await?;
        }
    }
    for hold in &expired {
        store
            .remove("holds", &format!("{}.json", hold.username))
            .await?;
    }
    Ok(())
}

/// Carry out one export intent: the page's "Take my data out", filed by the
/// handler with the account the session belongs to and nothing else. The session
/// that proves it is `verify`'s.
///
/// The bundle is written into the member's own chroot and its path recorded on
/// the request before the ready notice goes, so a notice that cannot be sent
/// leaves that one bundle for the retry to reuse; a member with no site or
/// upload key has the same written part mailed encrypted instead, and one with
/// no published key at all settles with the text that says what is still
/// reachable and sends nothing. The request's line is closed with what was done
/// so the page's own ask does not stay open. A replayed pass settles from that
/// line rather than delivering again. The journal line names the application
/// the account was approved from when the copy is still inside ADR 0005's
/// purge; an export after the purge has no status token left to name and
/// journals none.
pub async fn export_account(
    cfg: &DrainConfig,
    store: &Store,
    intent: ExportIntent,
    file: &str,
) -> Result<Settlement, Transitions> {
    let username = intent.username.as_str();
    let id = if intent.id.is_empty() {
        file.trim_end_matches(".json").to_string()
    } else {
        intent.id.clone()
    };
    // The spec records one `requests.jsonl` line per data-subject request, and
    // a page-filed export is one. It is written before the answer, keyed by the
    // intent's own id so a retry after a failed pass does not append a second
    // request for the same ask.
    let existing = store
        .log(&format!("accounts/{username}/requests.jsonl"))
        .jsonl::<kyriakon_control_core::account::requests::RequestLine>()
        .await?
        .into_iter()
        .find(|line| line.id == id);
    // The day the request is answered. A retry reads the recorded line's own
    // receipt date, so the same pass that finishes the export closes the same
    // line on the same day rather than moving the date the answer carries.
    let received = existing
        .as_ref()
        .map(|line| line.received.clone())
        .unwrap_or_else(|| {
            kyriakon_control_core::util::date_string(
                kyriakon_control_core::account::requests::today(),
            )
        });
    if existing.is_none() {
        kyriakon_control_core::account::requests::record(
            store,
            kyriakon_control_core::account::requests::NewRequest {
                username,
                kind: "access",
                received: &received,
                // The session is the page's whole claim, and it was opened by
                // the password check the runbook names.
                evidence: "the account page's password check",
                identity: "password",
                note: Some("export filed from the account page"),
                identity_at: None,
                fee_at: None,
                id: Some(id.as_str()),
            },
        )
        .await?;
    }
    let status_token = store
        .account_application_text(username)
        .await?
        .and_then(|text| serde_json::from_str::<Value>(&text).ok())
        .and_then(|copy| {
            copy.get("status_token")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .unwrap_or_default();
    let account = store.account(username).await?.ok_or_else(|| {
        Transitions::Lifecycle(Error::AccountRecordMissing {
            username: username.to_string(),
        })
    })?;
    let application = ApplicationRef::application(username.to_string(), status_token);
    // A pass that delivered and closed but crashed before its journal line is
    // replayed by the next pass. The delivered bundle is already on the line,
    // so the replay settles from it rather than delivering again: the page
    // path would reuse the bundle it already wrote, and the mailed path would
    // send the member a second encrypted copy.
    if let Some(line) = existing.as_ref().filter(|line| line.done.is_some()) {
        let delivered = line
            .bundle
            .clone()
            .or_else(|| line.done.clone())
            .unwrap_or_default();
        return Ok(Settlement::line(
            "applied",
            application,
            Some(format!("already settled: {delivered}")),
        ));
    }
    // A member who cannot open sftp cannot reach a bundle written into the
    // chroot, whether the cause is a missing site, no upload key, or a lapse or
    // suspension that removed the member from the `members` group. The same
    // written part goes by mail instead. An existing path that cannot be read is
    // left to `materialise` to report rather than silently mailed around.
    let chroot = std::path::Path::new(&cfg.public_root).join(format!("{username}.kyriakon.net"));
    let absent =
        std::fs::symlink_metadata(&chroot).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound);
    // A closing account keeps sftp only if it had it before the closure. One
    // closing from a lapse, suspension or hold has no access to write into.
    let sftp_stopped = matches!(
        account.state,
        Standing::Lapsed | Standing::Suspended | Standing::Held
    ) || (account.state == Standing::Closing
        && matches!(
            account.closing_prior_state(),
            Standing::Lapsed | Standing::Suspended | Standing::Held
        ));
    let mailed = absent || account.upload_keys.is_empty() || sftp_stopped;
    if mailed && !export::has_mail_key(cfg, username) {
        // No published key cannot be fixed by retrying: close the request with
        // what is still reachable, so the docket settles and the operator is
        // told once rather than every pass.
        let done = export::reachable();
        let delivered_on = kyriakon_control_core::util::date_string(
            kyriakon_control_core::account::requests::today(),
        );
        kyriakon_control_core::account::requests::close(store, &id, &delivered_on, &done).await?;
        return Ok(Settlement::line("applied", application, Some(done)));
    }
    let (bundle, done) = if mailed {
        let bundle = export::deliver_by_mail(cfg, store, username).await?;
        // The mailed notice is the delivery, so the bundle is recorded once
        // the attachment went.
        kyriakon_control_core::account::requests::set_bundle(store, &id, username, &bundle).await?;
        (bundle, "mailed encrypted to the member's mail key")
    } else {
        // A page bundle recorded by a pass whose notice failed is complete.
        // Finish the notice from it rather than writing the member a second
        // copy of their data; only a first pass materialises a bundle. The
        // member owns the stamp directory after it is handed over, so confirm
        // the tree is still there before the notice claims it is.
        let bundle = match existing
            .as_ref()
            .and_then(|line| line.bundle.clone())
            .filter(|bundle| {
                bundle.starts_with("export/") && export::bundle_complete(cfg, username, bundle)
            }) {
            Some(bundle) => bundle,
            None => {
                let bundle = export::materialise(cfg, store, username).await?;
                // Recorded before the notice: an enqueue that fails then
                // leaves this one bundle for the retry, not a second copy.
                kyriakon_control_core::account::requests::set_bundle(store, &id, username, &bundle)
                    .await?;
                bundle
            }
        };
        export::notify(cfg, store, username, &bundle).await?;
        (bundle, "delivered to the member's export directory")
    };
    // Close the line the export answers, so the page's own export is not left
    // open in the operator's docket.
    // The answer date is the day the bundle was delivered, not the day it was
    // asked for: a delivery that slipped past the filing day must not read as
    // on time.
    let delivered_on =
        kyriakon_control_core::util::date_string(kyriakon_control_core::account::requests::today());
    kyriakon_control_core::account::requests::close(store, &id, &delivered_on, done).await?;
    Ok(Settlement::line(
        "applied",
        application.clone(),
        Some(if mailed {
            format!("the bundle was {bundle}")
        } else {
            format!("the bundle is at {bundle}")
        }),
    ))
}

/// Erase what an approval that began left on the box, for a decline over a
/// failed approval. The approval journals "applying" before it provisions and
/// writes `accounts/<user>/account.json` last, so a failure in between leaves a
/// live OS account, its Maildir, the keyring file, the published key and the
/// virtuals line with no record any sweep starts from; a decline accepted over
/// that would leave an account nobody owns and a name held by it. `true` means
/// something was erased.
///
/// A record means the account was made, so the delete transition's own path
/// applies, with the published key's removal ahead of it. Without one the box is
/// cleared the way a closed account is: the name held for ninety days, the
/// stored key dropped, `delete-user.sh`, the published key and the keyring
/// entry. Nothing is held when the box never held the name: the approval stopped
/// before `add-user.sh`, so no address could have received mail for it. The
/// published key is removed either way, because the approval publishes it before
/// the record is written and a name reused after the hold would otherwise meet a
/// publish that refuses to replace it. A failed script fails the decline,
/// leaving its intent for the next pass.
pub(super) async fn erase_half_made(
    cfg: &DrainConfig,
    store: &Store,
    journal: &Journal,
    username: &str,
) -> Result<bool, Transitions> {
    if let Some(account) = store.account(username).await? {
        // A group mailbox carries this name but is another transition's
        // account. A failed person approval began under the same name, and
        // erasing the group's mailbox would take its mail with it.
        if account.group.is_some() {
            return Ok(false);
        }
        // Before the deletion, so the drift check never sees a key that is
        // published and no longer served.
        remove_published_key(cfg, username).await?;
        delete_account(cfg, store, journal, username, false).await?;
        return Ok(true);
    }
    let on_box = account_on_box(cfg, username)?;
    if on_box {
        hold_name(store, username).await?;
    }
    store.remove("keys", &format!("{username}.pub")).await?;
    if on_box {
        run_script(cfg, "delete-user.sh", &[username]).await?;
    }
    remove_published_key(cfg, username).await?;
    remove_keyring_entry(cfg, username).await?;
    Ok(on_box)
}

/// Release `username` when nothing holds it, for a purge whose application is
/// going. `true` means the caller may finish; `false` means the box could not be
/// asked or the script failed, and the caller leaves its record for the next
/// pass.
///
/// The box is the oracle and the record only a fast path: an account made by the
/// operator or by a script run by hand has no record, and the front end never
/// checks whether a name is taken, so either form means the name is in use and
/// the purge must not delete what holds it. The one exception is `half_made`: a
/// box account with no record whose declined application's own approval began is
/// the account that approval never finished making, and the purge erases it
/// rather than leave it unowned. A failed script leaves the record for the next
/// pass rather than losing the release, and its error is reported once rather
/// than every minute.
async fn release_username(
    cfg: &DrainConfig,
    store: &Store,
    journal: &Journal,
    purge_id: &str,
    kind: &str,
    username: &str,
    half_made: bool,
) -> Result<bool, Transitions> {
    let recorded = match store.account(username).await {
        Ok(record) => record.is_some(),
        Err(e) => {
            // The account holding the name cannot be read, so the purge cannot
            // tell whether releasing the name would take an account with it.
            // Report and leave the application for the next pass rather than
            // release on a guess.
            report_record(
                cfg,
                store,
                journal,
                "account",
                username,
                &Transitions::from(e),
            )
            .await;
            return Ok(false);
        }
    };
    // Only a name with nothing over it is asked of the box, and only the
    // half-made case is read as the decline's own.
    let on_box = !recorded && account_on_box(cfg, username)?;
    let half_made = half_made && on_box;
    if half_made {
        // The account held an address long enough to receive mail, so the name
        // is held for ninety days as a closed account's is.
        if let Err(e) = hold_name(store, username).await {
            report_failure(cfg, store, journal, purge_id, kind, &e).await;
            return Ok(false);
        }
        // The approval published the key before it wrote the record, so the
        // half-made account's own publications go with it: the repository's
        // key first, then the box keyring entry, then the account itself.
        if let Err(e) = remove_published_key(cfg, username).await {
            report_failure(cfg, store, journal, purge_id, kind, &e).await;
            return Ok(false);
        }
        if let Err(e) = remove_keyring_entry(cfg, username).await {
            report_failure(cfg, store, journal, purge_id, kind, &e).await;
            return Ok(false);
        }
    }
    if !recorded && (!on_box || half_made) {
        if let Err(e) = run_script(cfg, "delete-user.sh", &[username]).await {
            report_failure(cfg, store, journal, purge_id, kind, &Transitions::from(e)).await;
            return Ok(false);
        }
    }
    Ok(true)
}

/// Clear away every declined application once ADR 0005's ninety days are up,
/// and release the username. Run once per drain pass, after the intents: this
/// is what carries the decline out without the application being touched again.
///
/// The status link is the shorter window: it stops answering a week after the
/// decision while the record itself is application data, which the privacy
/// notice holds for ninety days. A decision taken late can leave the link
/// answering after the ninety days, so the answers are cleared on time and only
/// the shell the page renders stays until the week is over.
pub async fn purge_declined(
    cfg: &DrainConfig,
    store: &Store,
    journal: &Journal,
) -> Result<(), Transitions> {
    let now = OffsetDateTime::now_utc();
    let today = now.date();
    for name in store.list("applications").await? {
        if !name.ends_with(".json") {
            continue;
        }
        let token = name.trim_end_matches(".json");
        let Some(record) = sweep_application(cfg, store, journal, token).await else {
            continue;
        };
        if !record.stage.starts_with("declined") {
            continue;
        }
        // The record is the handler's, so its token can name another file: the
        // write below lands under the name this loop derived, never the field.
        if !store::is_status_token(token) || record.status_token.as_str() != token {
            report_record(
                cfg,
                store,
                journal,
                "application",
                token,
                &Transitions::Lifecycle(Error::ApplicationNamesAnotherToken {
                    name: name.to_string(),
                }),
            )
            .await;
            continue;
        }
        let Some(decided_at) = record.decided_at.as_deref() else {
            continue;
        };
        // The link's week and ADR 0005's ninety days are both promises. Before
        // the ninety days end the record is held whatever the link does.
        if !purge_due(&record.filed_at, today) {
            continue;
        }
        // A decision taken late can leave the link answering after the ninety
        // days. Keep the facts the status page renders and clear the answers,
        // so the data ends on time without cutting the week short.
        if util::link_answers(decided_at, now) {
            keep_record_join(store, token, &record).await?;
            continue;
        }
        // The record was written by the unprivileged half, so the username is
        // revalidated before it can reach a root script's argv; a record whose
        // name does not fit is skipped rather than erroring the whole pass.
        if validate::username_shape(&record.username).is_some() {
            Transitions::Lifecycle(Error::DeclinedNoUsername {
                name: name.to_string(),
            })
            .report("the purge sweep");
            continue;
        }
        let app = ApplicationRef::application(record.username.clone(), record.status_token.clone());
        let purge_id = format!("purge-{}", record.status_token);
        // A purge that keeps failing backs off, and its error is mailed once,
        // through the same rule the intents use.
        if !due(journal, &purge_id, now) {
            continue;
        }
        // The journal line goes before the transition, as it does for an intent,
        // and once: a pass that already released the name does not release it
        // again, and a crash after the line still clears the record away.
        if !journal.has(&purge_id, "purged") {
            if !journal.has(&purge_id, "applying") {
                write_journal(
                    store,
                    journal,
                    &cfg.release,
                    &purge_id,
                    "decline",
                    &app,
                    "applying",
                    Some("ADR 0005's ninety days are up; the username is being released"),
                )
                .await?;
            }
            // Release the name only when nothing holds it. A body's approval
            // makes the group's mailboxes, not an account of the site owner's,
            // so only a person application can hold a half-made account here.
            let half_made =
                record.domain.is_none() && journal.approval_started(&record.status_token).is_some();
            if !release_username(
                cfg,
                store,
                journal,
                &purge_id,
                "decline",
                &record.username,
                half_made,
            )
            .await?
            {
                continue;
            }
            write_journal(
                store,
                journal,
                &cfg.release,
                &purge_id,
                "decline",
                &app,
                "purged",
                Some("the application was cleared away"),
            )
            .await?;
        }
        // The review copy goes first. `applications/` is the only name the next
        // pass enumerates, so it stays until the answers in `reviewed/` are
        // gone; a failure here leaves the record to be retried rather than an
        // orphaned snapshot no pass reaches.
        store.remove("reviewed", &name).await?;
        store.remove("applications", &name).await?;
    }
    Ok(())
}

/// Whether ADR 0005's window has ended for a record filed at `filed_at`. A stamp
/// that cannot be read is `false`, so the purge fails closed: without a date the
/// boundary cannot be proved, which is the export's rule too.
fn purge_due(filed_at: &str, today: time::Date) -> bool {
    OffsetDateTime::parse(filed_at, &Rfc3339)
        .ok()
        .is_some_and(|filed| !export::within_purge(filed.date(), today))
}

/// Whether an approval's payment window is still open on `today`. Only the
/// payment block is read: a mailbox copy is written before the decision stamp,
/// and a group's shared record is stamped after provisioning, so `stage` is not
/// a field both shapes share.
fn payment_window_open(payment: Option<&Payment>, today: time::Date) -> bool {
    let Some(payment) = payment else {
        return false;
    };
    payment.paid_until.is_none()
        && payment.window.as_ref().is_some_and(|window| {
            window.state == WindowState::Open
                && OffsetDateTime::parse(&window.closes_at, &Rfc3339)
                    .ok()
                    .is_some_and(|closes| closes.date() >= today)
        })
}

/// The payment block a mailbox copy carries, for the loop that reads the copy
/// as `Value`.
fn copy_payment(copy: &Value) -> Option<Payment> {
    copy.get("payment")
        .and_then(|payment| serde_json::from_value(payment.clone()).ok())
}

/// Write a mailbox copy back with only the token, the filing date and the
/// payment block. The answers, keys, addresses and acceptances go.
async fn keep_copy_join(
    store: &Store,
    mailbox: &str,
    copy: &Value,
    token: &str,
    payment: Option<&Value>,
) -> Result<(), Transitions> {
    let mut kept = json!({
        "status_token": token,
        "filed_at": copy.get("filed_at").cloned().unwrap_or(Value::Null),
    });
    if let Some(payment) = payment.or_else(|| copy.get("payment")) {
        kept["payment"] = payment.clone();
    }
    let bytes = serde_json::to_vec_pretty(&kept).map_err(|source| Transitions::Json {
        context: "encode the application copy",
        source,
    })?;
    store
        .write_application_copy(mailbox, &bytes)
        .await
        .map_err(Transitions::from)
}

/// Drop the fields ADR 0005 bounds from an application record.
fn strip_answers(record: &mut Record) {
    record.answers.clear();
    record.mail_keys.clear();
    record.upload_key = None;
    record.acceptances.clear();
    record.outside_address = None;
    record.password_link = None;
    record.confirmation_at = None;
}

/// Write the shared record back with its answers gone, keeping the payment join
/// and the domain, so the card pass can resolve a payment through it and a
/// declined body is still known to be a body.
async fn keep_record_join(store: &Store, token: &str, record: &Record) -> Result<(), Transitions> {
    let mut kept = record.clone();
    strip_answers(&mut kept);
    let bytes = serde_json::to_vec_pretty(&kept).map_err(|source| Transitions::Json {
        context: "encode the application record",
        source,
    })?;
    store
        .write_filed_application(token, &bytes)
        .await
        .map_err(Transitions::from)?;
    // The snapshot is what the card pass resolves a payment through, so it is
    // never rebuilt from this handler-owned record: strip the answers from the
    // snapshot itself, keeping the payment block root wrote. An approval that
    // predates snapshots has none, and the card pass resolves it from the
    // root-owned account; creating one here would install the handler's block.
    // A damaged snapshot is left alone for the operator.
    let snapshot = match store.reviewed_application(token).await {
        Ok(Some(snapshot)) => snapshot,
        Ok(None) => return Ok(()),
        Err(e) => {
            Transitions::from(e).report("the purge sweep");
            return Ok(());
        }
    };
    keep_snapshot_join(store, token, &snapshot).await
}

/// Write a reviewed snapshot back with its answers gone and its payment join
/// kept. The snapshot is root's own copy, so nothing here reads the handler's
/// record.
async fn keep_snapshot_join(
    store: &Store,
    token: &str,
    snapshot: &Record,
) -> Result<(), Transitions> {
    let mut kept = snapshot.clone();
    strip_answers(&mut kept);
    let bytes = serde_json::to_vec_pretty(&kept).map_err(|source| Transitions::Json {
        context: "encode the reviewed application",
        source,
    })?;
    store
        .write_reviewed_application(token, &bytes)
        .await
        .map_err(Transitions::from)
}

/// The status tokens queued intents name. An approval writes `mark_decided`
/// last, so a failure or a backoff leaves the record at `received` with its
/// intent still in `intents/`; the purge must not take the record out from under
/// that retry.
async fn queued_tokens(store: &Store) -> Result<HashSet<String>, Transitions> {
    let mut queued = HashSet::new();
    for name in store.list("intents").await? {
        let Some(text) = store.intent_text(&name).await? else {
            continue;
        };
        let Ok(value) = serde_json::from_str::<Value>(&text) else {
            continue;
        };
        if let Some(token) = value
            .get("application")
            .and_then(|application| application.get("status_token"))
            .and_then(Value::as_str)
        {
            queued.insert(token.to_string());
        }
    }
    Ok(queued)
}

/// Clear away the application answers ADR 0005 gives ninety days. Run once per
/// drain pass, beside [`purge_declined`].
///
/// Three shapes outlive their decision: the copy in each mailbox's
/// `accounts/<username>/application.json`, which an approval and a group's
/// provisioning write (a group's copy is in every mailbox); an abandoned
/// `applications/<token>.json` still in `received`; and a decided record whose
/// mailbox copies are already gone, which no account reaches. A fourth is the
/// reviewed snapshot whose application file went first: an interrupted pass
/// leaves it in `reviewed/` with nothing to enumerate it, and
/// [`purge_orphaned_reviews`] clears it from its own date and payment block. The
/// journal line is the token's own, `purge-<token>`, so a retry that has already
/// cleared one copy does not journal a second line. `account.json` is untouched:
/// the payment and the outside address stay with the account, and only an
/// abandoned name is released. A declined record belongs to [`purge_declined`].
pub async fn purge_applications(
    cfg: &DrainConfig,
    store: &Store,
    journal: &Journal,
) -> Result<(), Transitions> {
    let now = OffsetDateTime::now_utc();
    let today = now.date();

    for mailbox in store.list("accounts").await? {
        let text = match store.account_application_text(&mailbox).await {
            Ok(Some(text)) => text,
            Ok(None) => continue,
            Err(e) => {
                report_record(
                    cfg,
                    store,
                    journal,
                    "application",
                    &mailbox,
                    &Transitions::from(e),
                )
                .await;
                continue;
            }
        };
        let copy: Value = match serde_json::from_str(&text) {
            Ok(copy) => copy,
            Err(_) => continue,
        };
        let (Some(token), Some(filed)) = (
            copy.get("status_token")
                .and_then(Value::as_str)
                .map(str::to_string),
            export::filed_day(&text),
        ) else {
            continue;
        };
        if export::within_purge(filed, today) {
            continue;
        }
        // The copy is the handler's, and the token becomes a name under
        // `applications/`: a planted value that is not the generated shape names
        // nothing under that directory. The account copy is not named by the
        // token, so it still goes.
        if !store::is_status_token(&token) {
            store
                .remove(&format!("accounts/{mailbox}"), "application.json")
                .await?;
            continue;
        }
        // The shared record is the join the card pass reads. It is stamped
        // after a group's copies are written, so an open window is looked for
        // in both before either file goes.
        let shared = match store.application(&token).await {
            Ok(shared) => shared,
            Err(e) => {
                let e = Transitions::from(e);
                report_record(cfg, store, journal, "application", &mailbox, &e).await;
                continue;
            }
        };
        let copy_payment = copy_payment(&copy);
        let shared_payment = shared.as_ref().and_then(|record| record.payment.as_ref());
        if payment_window_open(copy_payment.as_ref(), today)
            || payment_window_open(shared_payment, today)
        {
            // ADR 0005 still bounds the answers. Keep only the token, the
            // filing date and the payment block, and take the same text out of
            // the shared record.
            let shared_value =
                shared_payment.and_then(|payment| serde_json::to_value(payment).ok());
            keep_copy_join(store, &mailbox, &copy, &token, shared_value.as_ref()).await?;
            if let Some(record) = shared.as_ref() {
                keep_record_join(store, &token, record).await?;
            }
            continue;
        }
        let purge_id = format!("purge-{token}");
        let app = ApplicationRef::application(mailbox.clone(), token.clone());
        if !journal.has(&purge_id, "purged") && !journal.has(&purge_id, "applying") {
            write_journal(
                store,
                journal,
                &cfg.release,
                &purge_id,
                "purge",
                &app,
                "applying",
                Some("ADR 0005's ninety days are up; the answers are being cleared away"),
            )
            .await?;
        }
        // The review copy goes first, then the token record, then the account
        // copy. Each step leaves the next pass a name to enumerate, so an
        // interruption cannot strand answers in `reviewed/`. A file already
        // gone reads as done, and the removal is not guarded by the journal,
        // so a group's other copies are cleared on the pass that has already
        // journalled this token.
        store.remove("reviewed", &format!("{token}.json")).await?;
        store
            .remove("applications", &format!("{token}.json"))
            .await?;
        store
            .remove(&format!("accounts/{mailbox}"), "application.json")
            .await?;
        if !journal.has(&purge_id, "purged") {
            write_journal(
                store,
                journal,
                &cfg.release,
                &purge_id,
                "purge",
                &app,
                "purged",
                Some("the application answers were cleared away"),
            )
            .await?;
        }
    }

    let queued = queued_tokens(store).await?;
    for name in store.list("applications").await? {
        if !name.ends_with(".json") {
            continue;
        }
        let token = name.trim_end_matches(".json");
        let Some(record) = sweep_application(cfg, store, journal, token).await else {
            continue;
        };
        // The record is the handler's, so its token can name another file: the
        // write below lands under the name this loop derived, never the field.
        if !store::is_status_token(token) || record.status_token.as_str() != token {
            report_record(
                cfg,
                store,
                journal,
                "application",
                token,
                &Transitions::Lifecycle(Error::ApplicationNamesAnotherToken {
                    name: name.to_string(),
                }),
            )
            .await;
            continue;
        }
        if !purge_due(&record.filed_at, today) {
            continue;
        }
        // An approval whose payment window is still open is not abandoned: its
        // link can still be charged, and this record is what resolves that
        // payment to the account. Keep the join, and take the answers out.
        if payment_window_open(record.payment.as_ref(), today) {
            keep_record_join(store, token, &record).await?;
            continue;
        }
        // A received record with its decision still queued is mid-approval, not
        // abandoned: skipping the purge lets the retry finish rather than
        // stranding an intent whose record has gone.
        if record.stage == "received" && queued.contains(&record.status_token) {
            continue;
        }
        // A declined record belongs to [`purge_declined`], which owns its
        // ninety-day window and its release; one still here is a release that
        // keeps failing or a late decision's link still answering, and clearing
        // it here would lose the release rather than complete it.
        if record.stage.starts_with("declined") {
            continue;
        }
        // `received` is the abandoned shape, whose name is released. Anything
        // else is decided: its mailbox copies would normally have carried it
        // out through the loop above, so a record still here has none left (an
        // account deleted before the window, or a group's mailboxes removed).
        // Its name belongs to an account or to a hold, and is not released.
        let abandoned = record.stage == "received";
        // The record was written by the unprivileged half, so the username is
        // revalidated before it can reach a root script's argv.
        if abandoned && validate::username_shape(&record.username).is_some() {
            Transitions::Lifecycle(Error::ApplicationNoUsername {
                name: name.to_string(),
            })
            .report("the purge sweep");
            continue;
        }
        let purge_id = format!("purge-{}", record.status_token);
        if !due(journal, &purge_id, now) {
            continue;
        }
        if !journal.has(&purge_id, "purged") {
            let app =
                ApplicationRef::application(record.username.clone(), record.status_token.clone());
            let what = if abandoned {
                "abandoned application"
            } else {
                "application record"
            };
            if !journal.has(&purge_id, "applying") {
                let note =
                    format!("ADR 0005's ninety days are up; the {what} is being cleared away");
                write_journal(
                    store,
                    journal,
                    &cfg.release,
                    &purge_id,
                    "purge",
                    &app,
                    "applying",
                    Some(&note),
                )
                .await?;
            }
            if abandoned {
                let half_made = record.domain.is_none()
                    && journal.approval_started(&record.status_token).is_some();
                if !release_username(
                    cfg,
                    store,
                    journal,
                    &purge_id,
                    "purge",
                    &record.username,
                    half_made,
                )
                .await?
                {
                    continue;
                }
            }
            let note = format!("the {what} was cleared away");
            write_journal(
                store,
                journal,
                &cfg.release,
                &purge_id,
                "purge",
                &app,
                "purged",
                Some(&note),
            )
            .await?;
        }
        // As in [`purge_declined`], the review copy goes first so an
        // interrupted pass still has the application file to enumerate.
        store.remove("reviewed", &name).await?;
        store.remove("applications", &name).await?;
    }
    purge_orphaned_reviews(cfg, store, journal).await?;
    Ok(())
}

/// Remove a reviewed snapshot no application file reaches: a pass interrupted
/// between the two removals, or a record an earlier release of this sweep left
/// behind. The snapshot is root's own copy, so its name is the only token
/// accepted and the file must have root's ownership; its filing date and the
/// payment block it carries decide it, as they do for the record it came from.
/// Anything that does not fit is reported and left for the operator: a bulk
/// removal of `reviewed/` would take a live payment join with it.
async fn purge_orphaned_reviews(
    cfg: &DrainConfig,
    store: &Store,
    journal: &Journal,
) -> Result<(), Transitions> {
    let today = OffsetDateTime::now_utc().date();
    for name in store.list("reviewed").await? {
        let Some(token) = name.strip_suffix(".json") else {
            continue;
        };
        if !store::is_status_token(token) {
            report_record(
                cfg,
                store,
                journal,
                "reviewed",
                token,
                &Transitions::Lifecycle(Error::ReviewNotStatusToken { name: name.clone() }),
            )
            .await;
            continue;
        }
        // A snapshot whose application file is still there belongs to one of
        // the sweeps above: that file is the name they enumerate. A damaged
        // record is reported by its own sweep and left here too.
        match store.application(token).await {
            Ok(None) => {}
            Ok(Some(_)) | Err(_) => continue,
        }
        let snapshot = match store.reviewed_application(token).await {
            Ok(Some(snapshot)) => snapshot,
            Ok(None) => continue,
            Err(e) => {
                report_record(
                    cfg,
                    store,
                    journal,
                    "reviewed",
                    token,
                    &Transitions::from(e),
                )
                .await;
                continue;
            }
        };
        if snapshot.status_token != token {
            report_record(
                cfg,
                store,
                journal,
                "reviewed",
                token,
                &Transitions::Lifecycle(Error::ReviewNamesAnotherToken { name: name.clone() }),
            )
            .await;
            continue;
        }
        if !root_written(store, &format!("reviewed/{name}")) {
            report_record(
                cfg,
                store,
                journal,
                "reviewed",
                token,
                &Transitions::Lifecycle(Error::ReviewNotRootWritten { name: name.clone() }),
            )
            .await;
            continue;
        }
        if !purge_due(&snapshot.filed_at, today) {
            continue;
        }
        // A window still open means a payment can still resolve through this
        // snapshot. Keep the join and take only the answers out, as the
        // mailbox sweep does for an open copy.
        if payment_window_open(snapshot.payment.as_ref(), today) {
            keep_snapshot_join(store, token, &snapshot).await?;
            continue;
        }
        store.remove("reviewed", &name).await?;
    }
    Ok(())
}

/// Whether `rel` was written by root. `reviewed/` is root's directory, and a
/// file there owned by anyone else is not evidence enough to remove; a test
/// run as the store's own owner has no second identity to check.
fn root_written(store: &Store, rel: &str) -> bool {
    use std::os::unix::fs::MetadataExt;
    if unsafe { libc::geteuid() } != 0 {
        return true;
    }
    std::fs::metadata(store.path(rel)).is_ok_and(|meta| meta.uid() == 0)
}

/// Remove every application draft nobody returned to. The capsule writes one
/// answer per request and stamps `updated_at` on each save, so the seven days
/// run from the last answer and a member still walking the flow is never swept
/// mid-way. A file that does not read as a draft is reported and left: it is
/// the applicant's answers, and deleting one on a guess is worse than a line in
/// the journal.
pub async fn purge_drafts(
    cfg: &DrainConfig,
    store: &Store,
    journal: &Journal,
) -> Result<(), Transitions> {
    let cutoff = OffsetDateTime::now_utc()
        - Duration::days(kyriakon_control_core::store::draft::RETENTION_DAYS);
    for name in store.list("drafts").await? {
        let Some(token) = name.strip_suffix(".json") else {
            continue;
        };
        let purge_id = format!("purge-draft-{token}");
        let subject = ApplicationRef::application("", token);
        let in_lock_id = purge_id.clone();
        let in_lock_subject = subject.clone();
        let removed = match store
            .purge_draft::<bool, Transitions, _>(token, |draft| async move {
                // A stamp that cannot be read is not an age this sweep can
                // prove, so the file stays for the operator's report rather
                // than being deleted.
                let Some(draft) = draft else {
                    return Ok((false, false));
                };
                let Ok(updated) = OffsetDateTime::parse(&draft.updated_at, &Rfc3339) else {
                    return Ok((false, false));
                };
                if updated > cutoff {
                    return Ok((false, false));
                }
                if !journal.has(&in_lock_id, "purged") && !journal.has(&in_lock_id, "applying") {
                    write_journal(
                        store,
                        journal,
                        &cfg.release,
                        &in_lock_id,
                        "draft",
                        &in_lock_subject,
                        "applying",
                        Some("the draft's seven days are up; the answers are being cleared away"),
                    )
                    .await?;
                }
                Ok((true, true))
            })
            .await
        {
            Ok(removed) => removed,
            Err(e) => {
                report_record(cfg, store, journal, "draft", token, &e).await;
                continue;
            }
        };
        // The line is written once the record is gone, inside the same lock, so
        // a save cannot bring the token back between the unlink and the note.
        if removed && !journal.has(&purge_id, "purged") {
            write_journal(
                store,
                journal,
                &cfg.release,
                &purge_id,
                "draft",
                &subject,
                "purged",
                Some("the abandoned draft answers were cleared away"),
            )
            .await?;
        }
    }
    Ok(())
}

/// Run the one deletion transition for every account whose seven-day closing
/// window has ended. Run once per drain pass after the intents: a page closure
/// only sets `closing`, and this is what carries the window out without the
/// account being touched again.
///
/// The journal id is the transition's own (`delete-<username>-<created_at>`), so
/// a failed pass backs off and mails the operator once through the same rule the
/// intents use, and a pass that already erased the account finds no record and
/// leaves the cleanup to [`finish_pending_deletes`].
pub async fn purge_closing(
    cfg: &DrainConfig,
    store: &Store,
    journal: &Journal,
) -> Result<(), Transitions> {
    let today = util::date_after_days(0);
    for username in store.list("accounts").await? {
        if validate::username_shape(&username).is_some() {
            continue;
        }
        let Some(account) = sweep_account(cfg, store, journal, &username).await else {
            continue;
        };
        if account.state != Standing::Closing {
            continue;
        }
        // A closing record without a date is not a window this pass can close;
        // leaving it visible is better than deleting on a guess.
        let Some(until) = account.closing_until.as_deref() else {
            continue;
        };
        if until > today.as_str() {
            continue;
        }
        let id = format!("delete-{}-{}", username, account.created_at);
        if !due(journal, &id, OffsetDateTime::now_utc()) {
            continue;
        }
        if let Err(e) = delete_account(cfg, store, journal, &username, true).await {
            report_failure(cfg, store, journal, &id, "delete", &e).await;
        }
    }
    // Boxed so the sweep's future does not sit inline in the drain's, which is
    // already near the thread stack a test runtime gives it.
    Box::pin(finish_pending_deletes(cfg, store, journal)).await
}

/// Finish the erasures whose account directory has already gone. `grace_sweep`
/// and `purge_closing` find accounts from the store directory `delete-user.sh`
/// removes, so a forge that was down when the published key was removed left no
/// record for a later pass to enumerate: the deletion returned an error after the
/// account was gone and reported that it would retry (#1074). The journal's
/// `applying` line is the durable marker, and this resumes from it once the
/// record is gone, removing what is already absent as done and recording
/// `applied` so the retry stops.
///
/// A record still in the store is the account sweeps' work; running the erasure
/// here as well would race their notice, refund and group removal. The ordinary
/// backoff applies, so a forge that stays down is retried on the same clock as
/// any other failing intent.
async fn finish_pending_deletes(
    cfg: &DrainConfig,
    store: &Store,
    journal: &Journal,
) -> Result<(), Transitions> {
    for (id, username) in journal.pending_deletes() {
        if store.account(&username).await?.is_some() {
            continue;
        }
        if !due(journal, &id, OffsetDateTime::now_utc()) {
            continue;
        }
        if let Err(e) = finish_erasure(cfg, store, journal, Some(&id), &username).await {
            report_failure(cfg, store, journal, &id, "delete", &e).await;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transitions::test_support::quota_config;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn a_free_accounts_note_falls_due_on_the_creation_day_clamped() {
        let leap = time::Date::from_calendar_date(2024, time::Month::February, 29).unwrap();
        // A common year has no 29 February, so the note falls due a day early
        // rather than being skipped for the year.
        assert_eq!(
            util::anniversary(leap, 2025).unwrap(),
            time::Date::from_calendar_date(2025, time::Month::February, 28).unwrap()
        );
        assert_eq!(
            util::anniversary(leap, 2028).unwrap(),
            time::Date::from_calendar_date(2028, time::Month::February, 29).unwrap()
        );
    }

    /// OpenBSD `repquota -u` output as the sweep reads it: two header lines and
    /// one row per uid, with the two over-limit markers between the name and the
    /// used figure. A `quota -v` block, which uses `Disk quotas for user`, and an
    /// empty table both yield nothing rather than a guess.
    #[test]
    fn a_repquota_report_yields_each_members_used_blocks() {
        let report = "                        KByte limits               File limits\n\
                      User            used    soft    hard  grace    used  soft  hard  grace\n\
                      alice             --   1024 5242880 5767168        --    10     0     0\n\
                      secretary         --    512 5242880 5767168        --     3     0     0\n";
        assert_eq!(
            parse_repquota(report),
            [("alice".to_string(), 1024), ("secretary".to_string(), 512)]
        );
        // A name that fills the ten-column field carries the markers with no
        // separating space.
        assert_eq!(
            parse_repquota(
                "User used soft hard grace used soft hard grace\n\
                 averylonguser--   2048 5242880 5767168        --     1     0     0\n"
            ),
            [("averylonguser".to_string(), 2048)]
        );
        // `quota -v`'s per-user blocks are another report entirely.
        assert!(parse_repquota(
            "Disk quotas for user alice (uid 1001):\n\
             Filesystem blocks quota limit grace files quota limit grace\n\
             /dev/sd1l 1024 5242880 5767168 10 0 0\n"
        )
        .is_empty());
        assert!(parse_repquota("").is_empty());
        assert!(parse_repquota("no quota table here\n").is_empty());
    }

    fn fixture_account(store_dir: &std::path::Path, username: &str) {
        let dir = store_dir.join(format!("accounts/{username}"));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("account.json"),
            serde_json::to_vec_pretty(&json!({
                "version": 1, "username": username, "state": "active",
                "decision": "approve", "decided_at": "2026-10-01T09:00:00Z",
                "rail": "cash", "no_charge": false,
                "created_at": "2026-10-01T09:00:00Z"
            }))
            .unwrap(),
        )
        .unwrap();
    }

    fn repquota_stub(dir: &std::path::Path, body: &str) -> String {
        let path = dir.join("bin/repquota");
        std::fs::write(
            &path,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n{body}",
                dir.join("repquota.args").display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path.to_str().unwrap().to_string()
    }

    #[tokio::test]
    async fn the_quota_sweep_records_usage_once_an_hour_and_shrugs_at_a_bad_report() {
        let dir = std::env::temp_dir().join(format!("onboard-quota-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("bin")).unwrap();
        std::fs::create_dir_all(dir.join("store")).unwrap();
        fixture_account(&dir.join("store"), "alice");
        fixture_account(&dir.join("store"), "secretary");
        let group_dir = dir.join("store/groups/parish.example");
        std::fs::create_dir_all(&group_dir).unwrap();
        std::fs::write(
            group_dir.join("group.json"),
            serde_json::to_vec_pretty(&json!({
                "version": 1, "domain": "parish.example", "name": "Parish",
                "kind": "parish",
                "payment": {"rail": "cash", "no_charge": false, "paid_until": null},
                "accounts": ["alice", "secretary"], "site_owner": "alice"
            }))
            .unwrap(),
        )
        .unwrap();
        let cfg = quota_config(&dir);
        let store = Store::new_for_test(&cfg.store_root);
        let journal = Journal::load(&store).await.unwrap();
        // The sweep takes `-u` and the mount the config names.
        cfg_script(
            &dir,
            "printf '%s\\n' 'User used soft hard grace used soft hard grace' 'alice -- 1024 5242880 5767168 -- 10 0 0' 'secretary -- 512 5242880 5767168 -- 3 0 0'\n",
        );

        refresh_space_used(&cfg, &store, &journal).await.unwrap();
        assert_eq!(
            store.account("alice").await.unwrap().unwrap().space_used,
            Some(1024 * 1024)
        );
        assert_eq!(
            store
                .account("secretary")
                .await
                .unwrap()
                .unwrap()
                .space_used,
            Some(512 * 1024)
        );
        assert_eq!(
            std::fs::read_to_string(dir.join("repquota.args")).unwrap(),
            "-u /home\n"
        );
        // The group holds the sum of its mailboxes' figures.
        let group = group_record(&store, "parish.example")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(group.space_used, Some((1024 + 512) * 1024));

        // The hour's cache: a second pass does not run the report again.
        cfg_script(
            &dir,
            "printf '%s\\n' 'User used soft hard grace used soft hard grace' 'alice -- 2048 5242880 5767168 -- 10 0 0'\n",
        );
        refresh_space_used(&cfg, &store, &journal).await.unwrap();
        assert_eq!(
            store.account("alice").await.unwrap().unwrap().space_used,
            Some(1024 * 1024)
        );
        assert_eq!(
            std::fs::read_to_string(dir.join("repquota.args"))
                .unwrap()
                .lines()
                .count(),
            1
        );

        // A report the parse cannot follow, on a fresh state, is a no-op rather
        // than a zero written over a real figure.
        std::fs::remove_file(store.path("quota-check.json")).unwrap();
        cfg_script(&dir, "printf 'no quota table here\\n'\n");
        refresh_space_used(&cfg, &store, &journal).await.unwrap();
        assert_eq!(
            store.account("alice").await.unwrap().unwrap().space_used,
            Some(1024 * 1024)
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Overwrite the fixture report without rebuilding the config.
    fn cfg_script(dir: &std::path::Path, body: &str) {
        repquota_stub(dir, body);
    }

    /// A key the production check accepts, so this test proves the notice
    /// retry and not the host's deployed helper path. The old inline block
    /// advertised AEAD: with /usr/local/libexec/keygen-check installed the
    /// rotation was refused before the notice, and without it the helper was
    /// uninspected, so the test changed verdict with the host.
    const ROTATION_TEST_KEY: &str =
        include_str!("../../../../../keygen/fixtures/generated-clean.asc");

    /// The enqueuer the rotation tests drive: the first message for the outside
    /// address fails as a temporary sendmail failure does, and every message it
    /// accepts is appended to `sent`. The outside address is the second notice,
    /// so the platform address's copy has already left when this fails.
    fn rotation_enqueuer(dir: &std::path::Path) -> String {
        std::fs::create_dir_all(dir.join("bin")).unwrap();
        let path = dir.join("bin/enqueuer.sh");
        std::fs::write(
            &path,
            format!(
                "#!/bin/sh\nmessage=$(cat)\n\
                 if [ ! -f '{failed}' ]; then\n\
                 \tcase \"$message\" in\n\
                 \t*\"To: secretary@example.invalid\"*) : > '{failed}'; exit 75;;\n\
                 \tesac\n\
                 fi\n\
                 printf '%s\\n' \"$message\" >> '{sent}'\n",
                failed = dir.join("failed-once").display(),
                sent = dir.join("sent").display(),
            ),
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path.to_str().unwrap().to_string()
    }

    /// An account with an outside address and a mail-key state the caller
    /// writes, in the v1 shape the record reads.
    fn rotation_account(dir: &std::path::Path, extra: serde_json::Value) {
        let account = dir.join("store/accounts/secretary");
        std::fs::create_dir_all(&account).unwrap();
        let mut record = json!({
            "version": 1, "username": "secretary", "state": "active",
            "decision": "approve", "decided_at": "2026-10-01T09:00:00Z",
            "rail": "cash", "no_charge": false,
            "created_at": "2026-10-01T09:00:00Z",
            "outside_address": "secretary@example.invalid"
        });
        record
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().expect("the extra account fields").clone());
        std::fs::write(
            account.join("account.json"),
            serde_json::to_vec_pretty(&record).unwrap(),
        )
        .unwrap();
    }

    /// A rotation that has applied is a key change the record must not repeat:
    /// the notice that failed after it is sent on the next pass, once per
    /// address, and the operator is alerted once for the one key change.
    #[tokio::test]
    async fn a_rotation_notice_lost_after_the_key_changed_is_retried_once_per_address() {
        let dir =
            std::env::temp_dir().join(format!("control-rotation-applied-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let fingerprint = kyriakon_control_core::mail::pgp::fingerprint(ROTATION_TEST_KEY)
            .expect("the fixture key parses");
        rotation_account(
            &dir,
            json!({
                "mail_key": "OLDFINGERPRINT",
                "rotation": {
                    "fingerprint": fingerprint,
                    "material": ROTATION_TEST_KEY,
                    "requested_at": "2026-11-20T09:00:00Z",
                    "applies_at": "2026-11-23T09:00:00Z"
                }
            }),
        );
        let mut cfg = quota_config(&dir);
        cfg.sendmail = rotation_enqueuer(&dir);
        let store = Store::new_for_test(&cfg.store_root);
        let journal = Journal::load(&store).await.unwrap();

        // The window has ended, so the key changes; the outside address's
        // enqueue fails, the pass reports it, and the notice stays owed.
        mail_key_rotations(&cfg, &store, &journal).await.unwrap();
        let account = store.account("secretary").await.unwrap().unwrap();
        assert_eq!(account.mail_key.as_deref(), Some(fingerprint.as_str()));
        assert!(account.rotation.is_none());
        assert_eq!(account.rotation_notices.len(), 1);

        // The next pass sends only the copy that did not leave. Each address
        // holds one, and the key change is not done twice.
        mail_key_rotations(&cfg, &store, &journal).await.unwrap();
        let sent = std::fs::read_to_string(dir.join("sent")).unwrap();
        for to in ["secretary@kyriakon.net", "secretary@example.invalid"] {
            assert_eq!(
                sent.matches(&format!("To: {to}\n")).count(),
                1,
                "{to} in: {sent}"
            );
        }
        assert_eq!(
            sent.matches("Subject: Your new mail key is in use").count(),
            2,
            "{sent}"
        );
        assert_eq!(
            sent.matches("Subject: kyriakon: keyring: mail key rotated")
                .count(),
            1,
            "the operator is alerted once for the one rotation: {sent}"
        );
        let account = store.account("secretary").await.unwrap().unwrap();
        assert!(account.rotation_notices.is_empty());
        assert_eq!(
            store
                .log("accounts/secretary/notices.jsonl")
                .jsonl::<store::Notice>()
                .await
                .unwrap()
                .len(),
            2
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A cancellation closes the window before it sends, so the retry must
    /// find the notice it owes rather than nothing to cancel, and must not
    /// reopen the window to send it.
    #[tokio::test]
    async fn a_cancellation_notice_lost_after_the_window_closed_is_retried_once_per_address() {
        let dir =
            std::env::temp_dir().join(format!("control-rotation-cancel-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        rotation_account(
            &dir,
            json!({
                "mail_key": "OLDFINGERPRINT",
                "rotation": {
                    "fingerprint": "NEWFINGERPRINT",
                    "material": "",
                    "requested_at": "2026-11-20T09:00:00Z",
                    "applies_at": "2026-11-23T09:00:00Z"
                }
            }),
        );
        let mut cfg = quota_config(&dir);
        cfg.sendmail = rotation_enqueuer(&dir);
        let store = Store::new_for_test(&cfg.store_root);
        let journal = Journal::load(&store).await.unwrap();
        let intent = || MailKeyIntent {
            id: "0123456789abcdefghjkmnpqrs".to_string(),
            kind: "mail-key".to_string(),
            username: "secretary".to_string(),
            action: "cancel".to_string(),
            ..MailKeyIntent::default()
        };

        // The window closes and the outside address's copy fails.
        assert!(mail_key(&cfg, &store, intent()).await.is_err());
        let account = store.account("secretary").await.unwrap().unwrap();
        assert!(account.rotation.is_none(), "the window stayed closed");
        assert_eq!(account.rotation_notices.len(), 1);

        // A retried cancel finds nothing to cancel and sends no second copy;
        // the pass after it sends the one notice that did not leave.
        mail_key(&cfg, &store, intent()).await.unwrap();
        mail_key_rotations(&cfg, &store, &journal).await.unwrap();
        let sent = std::fs::read_to_string(dir.join("sent")).unwrap();
        for to in ["secretary@kyriakon.net", "secretary@example.invalid"] {
            assert_eq!(
                sent.matches(&format!("To: {to}\n")).count(),
                1,
                "{to} in: {sent}"
            );
        }
        assert_eq!(
            sent.matches("Subject: Your mail key replacement was cancelled")
                .count(),
            2,
            "{sent}"
        );
        let account = store.account("secretary").await.unwrap().unwrap();
        assert!(account.rotation_notices.is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
