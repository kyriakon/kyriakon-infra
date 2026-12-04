//! The card rail: the webhook pass that settles Stripe's events.
//!
//! The card link and the payment instructions the account pages, the approval
//! mail and the renewal note carry live in `payments::rails`.

use super::boxrun::{run_script, script_error, spawn_script};
use super::groups::group_record;
use super::lifecycle::{dns_contact, report_record};
use super::payments::{restore_group_mailboxes, sync_payment_copy, token_join};
use super::report_failure;
use super::Error as Transitions;
use kyriakon_control_core::account::sign;
use kyriakon_control_core::account::state::Standing;
use kyriakon_control_core::config::DrainConfig;
use kyriakon_control_core::flow::validate;
use kyriakon_control_core::mail::notice;
use kyriakon_control_core::payments::ledger::Ledger;
use kyriakon_control_core::payments::ledger::LedgerLine;
use kyriakon_control_core::payments::target::PaymentTarget;
use kyriakon_control_core::store::journal::Journal;
use kyriakon_control_core::store::{self, Account, GroupRecord, Store};
use kyriakon_control_core::util;
use serde_json::Value;
use std::collections::HashSet;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

mod error;
pub use self::error::Error;

/// How far a webhook's timestamp may be from this box's clock at the moment
/// the handler accepted the delivery. Stripe's own libraries default to five
/// minutes, and the box runs NTP so the window means something. A timestamp
/// more than this from the delivery's arrival is a replay, not a delivery.
const WEBHOOK_TOLERANCE: i64 = 300;

/// Settle the Stripe events the handler wrote under `webhooks/`.
///
/// The handler holds no secret and verifies nothing: it stores the raw body and
/// the `Stripe-Signature` header and answers 2xx. This pass is the half with the
/// secret, so it is the half that decides. The first sight of an event is
/// verified over the exact bytes received, inside five minutes of the arrival
/// the handler stamped beside it, and against every `v1` value the header
/// carries (a rolled secret signs with two);
/// its id is then recorded in root-only `verified/`. A later pass trusts that
/// record and checks only the HMAC: a deferred event is waiting for the event it
/// follows, not late, so the clock no longer deletes it. The record goes when
/// the event is applied or settles.
///
/// A pair never proven is refused and both files are deleted, which is what a
/// forged or replayed delivery is. A pair proven before keeps its queue entry if
/// a later check fails: the bytes or the secret changed, and a money-bearing
/// event is not root's to drop. A verified event is deduplicated on its id and
/// on `(type, object.id)`, applied, recorded in root-only `verified/processed.jsonl`, and
/// only then removed.
///
/// An event that cannot be applied yet — the Stripe API unreachable for an
/// invoice's subscription — is left in place so the next pass tries again. The
/// date is never extended on trust.
pub async fn stripe_webhooks(
    cfg: &DrainConfig,
    store: &Store,
    journal: &Journal,
) -> Result<(), Transitions> {
    // A box whose card rail is not configured yet has no secret, and a pass
    // with nothing to verify must not fail every minute. The first delivery
    // makes the missing secret loud.
    if !store
        .list("webhooks")
        .await?
        .iter()
        .any(|n| n.ends_with(".body"))
    {
        return Ok(());
    }
    // A missing secret is a misconfigured box, not a failed pass: mailed once,
    // and the deliveries stay for the pass that has a secret to verify them.
    let secret = match sign::read_key(std::path::Path::new(&cfg.stripe_webhook_secret)) {
        Ok(secret) => secret,
        Err(e) => {
            report_failure(
                cfg,
                store,
                journal,
                "stripe-secret",
                "config",
                &Transitions::from(e),
            )
            .await;
            return Ok(());
        }
    };
    let mut seen = processed_events(store).await?;
    // A checkout that attaches a subscription is settled before the invoice
    // that names it, whatever order the two files were written in: Stripe does
    // not promise the order, and the invoice has no other way to find the
    // account. An invoice with no target yet is left for the next pass, so a
    // delivery that genuinely arrives first is not dropped.
    for checkout_first in [true, false] {
        for name in store.list("webhooks").await? {
            let Some(id) = name.strip_suffix(".body") else {
                continue;
            };
            let pair = match store.read_webhook_pair(id).await {
                Ok(Some(pair)) => pair,
                // A pair another iteration of this pass already settled.
                Ok(None) => continue,
                Err(e) => {
                    // An unreadable body or signature is transient (EMFILE,
                    // EIO, EACCES). The delivery stays for the next pass: it is
                    // money, and a genuine pair is not ours to delete.
                    Transitions::from(e).report(&format!("webhook {id}"));
                    continue;
                }
            };
            let received = pair.received;
            let body = pair.body;
            let sig = pair.signature;
            // The body is parsed first, because the event id in it decides
            // whether this is the first sight of the delivery. A body that is
            // not JSON is refused whatever the id would have said.
            let event: Value = match serde_json::from_slice(&body) {
                Ok(event) => event,
                Err(e) => {
                    Transitions::Json {
                        context: "parse the webhook",
                        source: e,
                    }
                    .report(&format!("webhook {id}"));
                    store.remove_webhook(id).await?;
                    continue;
                }
            };
            let event_id = event.get("id").and_then(Value::as_str).unwrap_or("");
            let kind = event.get("type").and_then(Value::as_str).unwrap_or("");
            // The id names a file under `verified/`, so its shape is checked
            // before it is joined into one. Stripe's ids are `evt_` and
            // alphanumerics; anything else is not an event this rail settles.
            if !event_id_shape(event_id) || kind.is_empty() {
                Transitions::Stripe(Error::NoEventIdOrType).report(&format!("webhook {id}"));
                store.remove_webhook(id).await?;
                continue;
            }
            // A delivery proven on an earlier pass is not judged against this
            // pass's clock: it is waiting for the event it follows, not late.
            // Only the HMAC is checked again.
            let record = match store.verified_webhook(event_id).await {
                Ok(record) => record,
                Err(e) => {
                    // A record that cannot be read is not proof, and dropping
                    // the pair could lose the payment it carries.
                    Transitions::from(e).report(&format!("webhook {id}"));
                    continue;
                }
            };
            let verified = match record {
                Some(_) => verify_signature(&secret, &sig, &body),
                None => {
                    // Recency is measured against the moment the handler took
                    // the delivery, not this pass's clock: a pass delayed by a
                    // restart or a slow step must not turn a genuine delivery
                    // into a replay. A pair queued before the handler wrote the
                    // stamp falls back to its body's mtime, which is when it was
                    // stored.
                    let arrived =
                        received.unwrap_or_else(|| OffsetDateTime::now_utc().unix_timestamp());
                    verify_webhook(&secret, &sig, &body, arrived)
                }
            };
            if let Err(why) = verified {
                why.report(&format!("webhook {id} refused"));
                // A pair never proven is forged, replayed or unreadable, and
                // stays the refusal it always was. One proven before keeps its
                // queue entry: the signatures or the secret changed since, and
                // the event is not ours to delete. The proof names the queue
                // entry it was taken from, so a forged pair carrying a proven
                // event id does not inherit the trust.
                let proven_pair = record
                    .as_ref()
                    .and_then(|value| value.get("pair").and_then(Value::as_str))
                    .is_some_and(|pair| pair == id);
                if !proven_pair {
                    store.remove_webhook(id).await?;
                }
                continue;
            }
            let object_id = event
                .pointer("/data/object/id")
                .and_then(Value::as_str)
                .unwrap_or("");
            let is_checkout = kind == "checkout.session.completed";
            // The first sight is recorded before anything can defer it, so a
            // later pass has the proof rather than a stale timestamp.
            if record.is_none() {
                let line = serde_json::json!({
                    "at": util::filed_at(),
                    "pair": id,
                    "event": event_id,
                    "type": kind,
                    "object": object_id,
                });
                let bytes = serde_json::to_vec(&line).map_err(|source| Transitions::Json {
                    context: "encode the verified event",
                    source,
                })?;
                store.ensure_dir("verified").await?;
                store
                    .write_record("verified", &format!("{event_id}.json"), &bytes)
                    .await?;
            }
            if is_checkout != checkout_first {
                continue;
            }
            if seen.contains(&format!("event:{event_id}")) {
                store.remove_webhook(id).await?;
                forget_verified(store, event_id).await?;
                continue;
            }
            if let Some(pair) = invoice_pair(kind, object_id) {
                if seen.contains(&pair) {
                    store.remove_webhook(id).await?;
                    forget_verified(store, event_id).await?;
                    continue;
                }
            }
            let created = event.get("created").and_then(Value::as_i64);
            match settle_event(cfg, store, journal, kind, &event, created).await {
                Ok(Settled::Applied) => {
                    let line = serde_json::json!({
                        "at": util::filed_at(),
                        "event": event_id,
                        "type": kind,
                        "object": object_id,
                    });
                    let bytes = serde_json::to_vec(&line).map_err(|source| Transitions::Json {
                        context: "encode the processed event",
                        source,
                    })?;
                    // A pair whose record cannot be written is left in place:
                    // the event is settled and must be retried, and dropping
                    // the webhook here would apply it twice.
                    if let Err(e) = store.log("verified/processed.jsonl").append(&bytes).await {
                        e.report(&format!(
                            "webhook {id} ({kind}) could not be recorded as processed; it will be retried"
                        ));
                        continue;
                    }
                    seen.insert(format!("event:{event_id}"));
                    if let Some(pair) = invoice_pair(kind, object_id) {
                        seen.insert(pair);
                    }
                    store.remove_webhook(id).await?;
                    forget_verified(store, event_id).await?;
                }
                // A valid event with nothing of ours in it settles nothing and
                // writes nothing; the pair is still removed so it is not retried.
                Ok(Settled::Ignored) => {
                    store.remove_webhook(id).await?;
                    forget_verified(store, event_id).await?;
                }
                // The account this names is not known yet, which a checkout
                // still in the directory, or one arriving later, will change.
                // The pair and its record stay for the pass that can settle it.
                Ok(Settled::Deferred) => {}
                Err(e) => {
                    e.report(&format!("webhook {id} ({kind}) could not be settled yet"));
                }
            }
        }
    }
    Ok(())
}

/// Whether the signature header proves this body, and that the delivery is
/// recent. Accepts only `v1`: `v0` is the test-only older scheme. The
/// comparison is constant time through [`sign::verify_bytes`], and every `v1`
/// value is tried so a secret mid-roll verifies either way.
///
/// The recency check is a replay guard, so it is first-sight only and `now` is
/// the delivery's arrival, not the pass's clock. A delivery whose id `verified/`
/// already records was proven once; the clock is not applied to it again.
pub fn verify_webhook(
    secret: &[u8],
    header: &str,
    body: &[u8],
    arrived: i64,
) -> Result<(), Transitions> {
    let (timestamp, payload, signatures) = signature_parts(header, body)?;
    if (arrived - timestamp).abs() > WEBHOOK_TOLERANCE {
        return Err(Transitions::Stripe(Error::TimestampOutOfWindow {
            timestamp,
            arrived,
        }));
    }
    check_signatures(secret, &payload, &signatures)
}

/// The HMAC alone, with no clock: a delivery already recorded under `verified/`
/// is verified against the secret again but not judged for recency, because a
/// deferred event is not late.
pub fn verify_signature(secret: &[u8], header: &str, body: &[u8]) -> Result<(), Transitions> {
    let (_, payload, signatures) = signature_parts(header, body)?;
    check_signatures(secret, &payload, &signatures)
}

/// The header split into its timestamp, the signed payload and its `v1` values.
fn signature_parts<'a>(
    header: &'a str,
    body: &[u8],
) -> Result<(i64, Vec<u8>, Vec<&'a str>), Transitions> {
    let mut timestamp: Option<i64> = None;
    let mut signatures: Vec<&str> = Vec::new();
    for part in header.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let (name, value) = part.split_once('=').ok_or_else(|| {
            Transitions::Stripe(Error::SignaturePartWithoutValue {
                part: part.to_string(),
            })
        })?;
        match name {
            "t" => {
                timestamp = Some(value.parse::<i64>().map_err(|source| {
                    Transitions::Stripe(Error::TimestampNotNumber {
                        value: value.to_string(),
                        source,
                    })
                })?);
            }
            "v1" => signatures.push(value),
            _ => {}
        }
    }
    let timestamp = timestamp.ok_or_else(|| Transitions::Stripe(Error::NoSignatureTimestamp))?;
    if signatures.is_empty() {
        return Err(Transitions::Stripe(Error::NoSignature));
    }
    let mut payload = timestamp.to_string().into_bytes();
    payload.push(b'.');
    payload.extend_from_slice(body);
    Ok((timestamp, payload, signatures))
}

fn check_signatures(secret: &[u8], payload: &[u8], signatures: &[&str]) -> Result<(), Transitions> {
    if signatures
        .iter()
        .any(|sig| sign::verify_bytes(secret, payload, sig))
    {
        Ok(())
    } else {
        Err(Transitions::Stripe(Error::NoMatchingSignature))
    }
}

/// Whether `id` has the shape Stripe gives an event and is safe as a filename
/// under `verified/`: `evt_`, then letters, digits and `_`. The id comes from
/// the body, so it is a shape check before it is a path; a longer bound keeps a
/// name the filesystem would refuse out of the record write.
pub fn event_id_shape(id: &str) -> bool {
    id.strip_prefix("evt_").is_some_and(|rest| {
        !rest.is_empty()
            && rest.len() <= 200
            && rest.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    })
}

/// The subscription an invoice belongs to, in either schema Stripe sends.
/// Endpoints pinned before `2025-03-31.basil` carry `subscription` at the top
/// level; that version moved it to `parent.subscription_details.subscription`
/// and the parent's `type` discriminator is what says the parent is a
/// subscription. A manual invoice has a null parent and names none, and a quote
/// parent is not a subscription even if its block shares the name.
fn invoice_subscription(object: &Value) -> Option<&str> {
    let named = object
        .get("subscription")
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty());
    if object.pointer("/parent/type").and_then(Value::as_str) == Some("subscription_details") {
        return object
            .pointer("/parent/subscription_details/subscription")
            .and_then(Value::as_str)
            .filter(|id| !id.is_empty())
            .or(named);
    }
    named
}

/// Whether a delivery still queued is this target's own paid invoice, so the
/// grace sweep should wait for the next pass rather than erase what the payment
/// was for. The match is on the subscription the invoice names, because that is
/// how the card rail joins an event to its account or group; a queued payment
/// for another subscription holds nothing. The arrival date is deliberately not
/// consulted: a verified renewal can be received before midnight on the day the
/// grace ends and still be unresolved after it, and a restart between the two
/// changes no record. A pair that cannot be read is treated as this target's,
/// because a genuine payment is not root's to delete.
///
/// Only `invoice.paid` moves a date; every other queued event is not a payment
/// and does not hold the deletion.
pub async fn queued_payment_for(
    store: &Store,
    subscription: Option<&str>,
) -> Result<bool, Transitions> {
    for name in store.list("webhooks").await? {
        let Some(id) = name.strip_suffix(".body") else {
            continue;
        };
        let body = match store.read_webhook_pair(id).await {
            Ok(Some(pair)) => pair.body,
            // Unreadable is a reason to hold rather than guess it unrelated.
            Err(_) => return Ok(true),
            // A pair another iteration already settled.
            Ok(None) => continue,
        };
        let Ok(event) = serde_json::from_slice::<Value>(&body) else {
            return Ok(true);
        };
        if event.get("type").and_then(Value::as_str) != Some("invoice.paid") {
            continue;
        }
        let Some(object) = event.pointer("/data/object") else {
            continue;
        };
        if invoice_subscription(object).is_some_and(|queued| Some(queued) == subscription) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Drop the first-sight record once the event has settled, so `verified/` does
/// not grow with every payment. A deferred event keeps it for the retry.
async fn forget_verified(store: &Store, event_id: &str) -> Result<(), Transitions> {
    store
        .remove("verified", &format!("{event_id}.json"))
        .await
        .map_err(Transitions::from)
}

/// The one pair key the dedup uses: an invoice is one payment, so a second
/// `invoice.paid` for the same invoice (with a fresh event id) settles nothing.
/// Every other event type is deduplicated on its id alone: one subscription's
/// `updated` arrives many times, and each one is a state to record.
fn invoice_pair(kind: &str, object: &str) -> Option<String> {
    (kind == "invoice.paid" && !object.is_empty()).then(|| format!("invoice.paid:{object}"))
}

/// The event ids and `(type, object)` pairs already settled. One append-only
/// record, so a resend sees what an earlier pass did.
async fn processed_events(store: &Store) -> Result<HashSet<String>, Transitions> {
    let mut seen = HashSet::new();
    for value in store
        .log("verified/processed.jsonl")
        .jsonl::<Value>()
        .await?
    {
        if let Some(event) = value.get("event").and_then(Value::as_str) {
            seen.insert(format!("event:{event}"));
        }
        if let (Some(kind), Some(object)) = (
            value.get("type").and_then(Value::as_str),
            value.get("object").and_then(Value::as_str),
        ) {
            if let Some(pair) = invoice_pair(kind, object) {
                seen.insert(pair);
            }
        }
    }
    Ok(seen)
}

/// One account or group the card rail belongs to, with the payment block the
/// event changes.
enum BillingTarget {
    Account(Box<Account>),
    Group(Box<GroupRecord>),
}

impl BillingTarget {
    fn stripe(&self) -> &store::StripeBilling {
        match self {
            BillingTarget::Account(a) => a.payment.as_ref().map(|p| &p.stripe).unwrap_or(&EMPTY),
            BillingTarget::Group(g) => &g.payment.stripe,
        }
    }

    fn stripe_mut(&mut self) -> &mut store::StripeBilling {
        match self {
            BillingTarget::Account(a) => {
                &mut a.payment.as_mut().expect("a target has a payment").stripe
            }
            BillingTarget::Group(g) => &mut g.payment.stripe,
        }
    }

    /// The paid date, when one is set. A free or unpaid account has none.
    fn paid_until(&self) -> Option<&str> {
        match self {
            BillingTarget::Account(a) => a.payment.as_ref()?.paid_until.as_deref(),
            BillingTarget::Group(g) => g.payment.paid_until.as_deref(),
        }
    }

    /// The token the ledger line is keyed by. An account's is its own; a
    /// group's is the one token the whole body shares, so a card payment for a
    /// group is one line that stops naming the body once the group is gone.
    fn token(&self) -> Option<&str> {
        match self {
            BillingTarget::Account(a) => a.payment.as_ref()?.token_ref.as_deref(),
            BillingTarget::Group(g) => g.payment.token_ref.as_deref(),
        }
    }

    /// The name the operator alert uses for this target: the account's username
    /// or the body's domain.
    fn label(&self) -> &str {
        match self {
            BillingTarget::Account(a) => &a.username,
            BillingTarget::Group(g) => &g.domain,
        }
    }

    /// The field and value a year's price is read from. An account pays its own
    /// price; a body's is the group price, not a person's price with a multiple.
    fn price<'a>(&self, cfg: &'a DrainConfig) -> (&'static str, &'a String) {
        match self {
            BillingTarget::Account(_) => ("price_gbp", &cfg.price_gbp),
            BillingTarget::Group(_) => ("group_price_gbp", &cfg.group_price_gbp),
        }
    }

    /// A payment extends the date and marks the window paid. A group's window
    /// closes the same way: one date, shared by every mailbox in it, and every
    /// mailbox a lapse had stopped comes back through the same restore loop a
    /// prepaid credit runs.
    async fn set_paid_until(
        &mut self,
        cfg: &DrainConfig,
        store: &Store,
        date: String,
    ) -> Result<(), Transitions> {
        match self {
            BillingTarget::Account(a) => {
                // A payment after a lapse restores access from the day it is
                // recorded. The restore runs before the record says active, as
                // the prepaid credit path does, so a failure leaves the account
                // lapsed and the retry repeats an idempotent script.
                if a.state == Standing::Lapsed {
                    run_script(cfg, "lapse-user.sh", &["--restore", &a.username]).await?;
                }
                let mut target = PaymentTarget::account(a);
                target.set_paid_until(date)?;
                target.restore_after_payment();
                target.clear_grace();
            }
            BillingTarget::Group(g) => {
                {
                    let mut target = PaymentTarget::group(g);
                    target.set_paid_until(date)?;
                    target.clear_grace();
                }
                restore_group_mailboxes(cfg, store, g).await?;
            }
        }
        Ok(())
    }

    /// Write the payment block this pass changed. Only a payment that moved the
    /// paid date restores a lapsed account, and then under its own lock too,
    /// because a console suspension can land between the read and the write.
    /// Every other event records its facts and leaves the standing alone.
    async fn save(&mut self, store: &Store, restore: bool) -> Result<(), Transitions> {
        match self {
            BillingTarget::Account(a) => PaymentTarget::account(a)
                .save(store, restore)
                .await
                .map_err(Transitions::from),
            BillingTarget::Group(g) => PaymentTarget::group(g)
                .save(store, false)
                .await
                .map_err(Transitions::from),
        }
    }

    /// Write the changed block into the record the status page reads. An
    /// account's copy is its retained application; a group's is the filed
    /// application its site owner's token names.
    async fn sync_copy(&mut self, store: &Store) -> Result<(), Transitions> {
        let owner = match self {
            BillingTarget::Account(a) => a.username.clone(),
            BillingTarget::Group(g) => g.site_owner.clone(),
        };
        let target = match self {
            BillingTarget::Account(a) => PaymentTarget::account(a),
            BillingTarget::Group(g) => PaymentTarget::group(g),
        };
        sync_payment_copy(store, &target, &owner, target.is_group()).await
    }

    /// The address a notice about this payment goes to: the member's outside
    /// address, or the mailbox the platform made. A group's notice goes to the
    /// address its application gave, which for a body is on the body's own
    /// domain rather than the platform's.
    async fn recipient(&self, store: &Store) -> String {
        match self {
            BillingTarget::Account(a) => a.notice_address(),
            BillingTarget::Group(g) => dns_contact(store, g)
                .await
                .unwrap_or_else(|_| format!("{}@{}", g.site_owner, g.domain)),
        }
    }
}

static EMPTY: store::StripeBilling = store::StripeBilling {
    subscription: None,
    customer: None,
    status: None,
    cancel_at_period_end: false,
    current_period_end: None,
    next_payment_attempt: None,
    failed_attempts: 0,
    last_invoice: None,
    last_event_at: None,
};

/// A target named by an application or a subscription.
#[derive(Clone)]
enum TargetRef {
    Account(String),
    Group(String),
}

async fn load_target(
    store: &Store,
    target: &TargetRef,
) -> Result<Option<BillingTarget>, Transitions> {
    match target {
        TargetRef::Account(username) => {
            let Some(account) = store.account(username).await? else {
                return Ok(None);
            };
            // A free approval has no payment block, so a card event is not its
            // to change.
            if account.payment.is_none() {
                return Ok(None);
            }
            Ok(Some(BillingTarget::Account(Box::new(account))))
        }
        TargetRef::Group(domain) => Ok(group_record(store, domain)
            .await?
            .map(|record| BillingTarget::Group(Box::new(record)))),
    }
}

/// The account or group a subscription belongs to, found by the id the checkout
/// event attached. Invoices name only the subscription, and the application
/// record may be long purged, so the subscription is the durable join.
///
/// A record that cannot be read is reported and fails this event. The filename
/// (a username or a domain) does not say whose subscription it is, so the scan
/// cannot skip a damaged record without risking settling the event as nobody's;
/// the delivery stays queued until the record is fixed.
async fn target_for_subscription(
    cfg: &DrainConfig,
    store: &Store,
    journal: &Journal,
    subscription: &str,
) -> Result<Option<TargetRef>, Transitions> {
    for username in store.list("accounts").await? {
        let account = match store.account(&username).await {
            Ok(account) => account,
            Err(e) => {
                // A corrupt account could own the subscription, so the scan
                // cannot skip it. Report the record and fail this event; the
                // delivery stays queued for the pass after the record is fixed.
                let error = Transitions::Store(e);
                report_record(cfg, store, journal, "account", &username, &error).await;
                return Err(error);
            }
        };
        let Some(account) = account else {
            continue;
        };
        if account
            .payment_state()
            .and_then(|p| p.stripe.subscription)
            .as_deref()
            == Some(subscription)
        {
            return Ok(Some(TargetRef::Account(username)));
        }
    }
    for domain in store.list("groups").await? {
        let record = match group_record(store, &domain).await {
            Ok(record) => record,
            Err(e) => {
                let error = e;
                report_record(cfg, store, journal, "group", &domain, &error).await;
                return Err(error);
            }
        };
        let Some(record) = record else {
            continue;
        };
        if record.payment.stripe.subscription.as_deref() == Some(subscription) {
            return Ok(Some(TargetRef::Group(domain)));
        }
    }
    Ok(None)
}

/// What settling one event did. `Deferred` leaves the pair in `webhooks/` for
/// the next pass, because the account it names is not attached yet.
enum Settled {
    Applied,
    Ignored,
    Deferred,
}

async fn settle_event(
    cfg: &DrainConfig,
    store: &Store,
    journal: &Journal,
    kind: &str,
    event: &Value,
    created: Option<i64>,
) -> Result<Settled, Transitions> {
    let object = event
        .pointer("/data/object")
        .ok_or_else(|| Transitions::Stripe(Error::NoEventObject))?;
    match kind {
        "checkout.session.completed" => checkout_completed(store, object).await,
        "invoice.paid" => invoice_paid(cfg, store, journal, object).await,
        "invoice.payment_failed" => invoice_payment_failed(cfg, store, journal, object).await,
        "invoice.payment_action_required" => {
            invoice_payment_action_required(cfg, store, journal, object).await
        }
        "customer.subscription.updated" | "customer.subscription.deleted" => {
            subscription_changed(
                cfg,
                store,
                journal,
                object,
                kind == "customer.subscription.deleted",
                created,
            )
            .await
        }
        "invoice.upcoming" => invoice_upcoming(cfg, store, journal, object).await,
        // Money the platform did not choose, so the operator answers it by
        // hand. The alert names the charge, and the settled line the caller
        // writes carries the same reference as `object`.
        "charge.dispute.created" => {
            charge_notice(
                cfg,
                kind,
                object,
                "decide the member's access by hand; nothing was revoked or refunded here",
            )
            .await
        }
        "charge.refunded" => {
            charge_notice(
                cfg,
                kind,
                object,
                "reconcile the paid-until date by hand if the refund was not one of ours",
            )
            .await
        }
        // Everything else the endpoint is not subscribed to. A verified event of
        // an unknown type is not an error; it is simply not ours.
        _ => Ok(Settled::Ignored),
    }
}

/// One `charge.*` event: tell the operator and settle, because the charge is
/// not ours to move money on or to refuse. The two objects differ. A dispute's
/// object is the dispute, which names its charge; a refund's object is the
/// charge, whose `amount` is the total and whose `amount_refunded` is the money
/// that came back. The processed line records the object's own id either way.
async fn charge_notice(
    cfg: &DrainConfig,
    kind: &str,
    object: &Value,
    todo: &str,
) -> Result<Settled, Transitions> {
    let text = |name: &str| object.get(name).and_then(Value::as_str);
    let found = if kind == "charge.dispute.created" {
        format!(
            "{kind} for dispute {} on charge {}",
            text("id").unwrap_or("an unnamed dispute"),
            text("charge").unwrap_or("an unnamed charge")
        )
    } else {
        let charge = text("id").unwrap_or("an unnamed charge");
        match object.get("amount_refunded").and_then(Value::as_i64) {
            Some(amount) => format!("{kind} for charge {charge}, {amount} minor units refunded"),
            None => format!("{kind} for charge {charge}"),
        }
    };
    notice::alert(cfg, "stripe", kind, &found, todo).await;
    Ok(Settled::Applied)
}

/// The account a payment token names, through the index the credit path uses:
/// `tokens/<ref>.json` → username → `accounts/<username>/account.json`. Only a
/// card account's own token resolves; anything else, including a status token
/// or a token whose record names another token, is not a reference this rail
/// answers. The account must carry a payment block, because a free approval has
/// nothing to settle.
async fn account_for_payment_reference(
    store: &Store,
    reference: &str,
) -> Result<Option<Account>, Transitions> {
    if !store::is_payment_token(reference) {
        return Ok(None);
    }
    // A record that is there and does not parse is drift, not a token that
    // names nothing: an `Ok(None)` here would settle the delivery as ignored
    // and delete it, so the caller gets the reason and leaves it for a retry.
    let Some(join) = store.token(reference).await? else {
        return Ok(None);
    };
    if join.token != reference || validate::username_shape(&join.username).is_some() {
        return Ok(None);
    }
    let Some(account) = store.account(&join.username).await? else {
        return Ok(None);
    };
    let Some(payment) = account.payment_state() else {
        return Ok(None);
    };
    if account.rail != "card"
        || account.no_charge
        || payment.token_ref.as_deref() != Some(reference)
    {
        return Ok(None);
    }
    Ok(Some(account))
}

/// The account or group a checkout's `client_reference_id` names. The index
/// resolves to one or the other: a person's token names their account, a
/// group's token names the group, so one subscription and one renewal write one
/// date for every mailbox in it.
async fn target_for_payment_reference(
    store: &Store,
    reference: &str,
) -> Result<Option<TargetRef>, Transitions> {
    if let Some(account) = account_for_payment_reference(store, reference).await? {
        return Ok(Some(TargetRef::Account(account.username)));
    }
    if !store::is_payment_token(reference) {
        return Ok(None);
    }
    let Some(join) = token_join(store, reference).await? else {
        return Ok(None);
    };
    let Some(domain) = join.group.as_deref() else {
        return Ok(None);
    };
    if validate::domain(domain).is_some() {
        return Ok(None);
    }
    let Some(group) = group_record(store, domain).await? else {
        return Ok(None);
    };
    if group.payment.no_charge
        || group.payment.rail != "card"
        || group.payment.token_ref.as_deref() != Some(reference)
    {
        return Ok(None);
    }
    Ok(Some(TargetRef::Group(domain.to_string())))
}

/// The account or group an application identifier names: the value the card
/// Payment Link carries as `client_reference_id`. The application record the
/// drain wrote at approval holds the payment block, and the token in it is what
/// the token index joins to the account. An identifier of another shape, a
/// record that is gone, and one with no token are refused: the payment token
/// never leaves the box now, so an event naming anything else settles nothing.
/// The purge takes the record ninety days in, long after the fourteen the
/// window runs.
async fn target_for_application(
    store: &Store,
    application: &str,
) -> Result<Option<TargetRef>, Transitions> {
    // Transition: approvals mailed before the link carried the application's
    // identifier put the `KYR-` payment token here instead. Those links are in
    // inboxes and Stripe will charge them, so a token of that shape still
    // resolves the way it did. No link minted since carries one.
    if store::is_payment_token(application) {
        return target_for_payment_reference(store, application).await;
    }
    if !store::is_status_token(application) {
        return Ok(None);
    }
    // The root-only snapshot is written at review and again, carrying the
    // payment block, at approval. It is authoritative: a snapshot without a
    // token is a free approval or an unapproved record, and the handler's copy
    // cannot add one.
    if let Some(record) = store.reviewed_application(application).await? {
        let Some(token) = record.payment.and_then(|payment| payment.token_ref) else {
            return Ok(None);
        };
        return target_for_payment_reference(store, &token).await;
    }
    // An approval that ran before the snapshot existed resolves from the
    // root-owned account it wrote. `payment.application_ref` is the status token
    // the card link carried, and the retained application copy inside the
    // mailbox names a group's token. The handler's `applications/` file is never
    // read here.
    for username in store.list("accounts").await? {
        let Some(account) = store.account(&username).await? else {
            continue;
        };
        if let Some(payment) = account.payment_state() {
            if payment.application_ref.as_deref() == Some(application) {
                if let Some(token) = payment.token_ref.as_deref() {
                    if let Some(target) = target_for_payment_reference(store, token).await? {
                        return Ok(Some(target));
                    }
                }
            }
        }
        let Some(domain) = account.group.as_deref() else {
            continue;
        };
        let Some(copy) = store.account_application_text(&username).await? else {
            continue;
        };
        let Ok(value) = serde_json::from_str::<Value>(&copy) else {
            continue;
        };
        if value.get("status_token").and_then(Value::as_str) == Some(application) {
            return Ok(Some(TargetRef::Group(domain.to_string())));
        }
    }
    Ok(None)
}

/// Attach a subscription and its customer to an account or a group, which is
/// all a checkout does. The date stays `invoice.paid`'s to set.
async fn attach_subscription(
    store: &Store,
    billing: &mut BillingTarget,
    subscription: &str,
    customer: Option<&str>,
) -> Result<(), Transitions> {
    let stripe = billing.stripe_mut();
    if stripe.subscription.as_deref() != Some(subscription) {
        // A replacement subscription starts clean: the old one's terminal
        // status and flags must not gate the new one's updates.
        stripe.status = None;
        stripe.cancel_at_period_end = false;
        stripe.current_period_end = None;
        stripe.last_event_at = None;
        stripe.last_invoice = None;
    }
    stripe.subscription = Some(subscription.to_string());
    stripe.customer = customer.map(str::to_string);
    billing.save(store, false).await
}

/// `checkout.session.completed`: the `client_reference_id` is the account's or
/// the group's application identifier, and the subscription and customer are
/// attached to what its record's token indexes. Nothing else happens:
/// `invoice.paid` owns the date, so a first payment extends exactly one year and
/// never two.
async fn checkout_completed(store: &Store, object: &Value) -> Result<Settled, Transitions> {
    let Some(reference) = object
        .get("client_reference_id")
        .and_then(Value::as_str)
        .filter(|t| !t.is_empty())
    else {
        return Ok(Settled::Ignored);
    };
    let Some(subscription) = object.get("subscription").and_then(Value::as_str) else {
        return Ok(Settled::Ignored);
    };
    let Some(target) = target_for_application(store, reference).await? else {
        return Ok(Settled::Ignored);
    };
    let Some(mut billing) = load_target(store, &target).await? else {
        return Ok(Settled::Ignored);
    };
    let customer = object.get("customer").and_then(Value::as_str);
    attach_subscription(store, &mut billing, subscription, customer).await?;
    Ok(Settled::Applied)
}

/// `invoice.paid`: retrieve the subscription and confirm it is `active`, then
/// extend the date one calendar year from the later of today and the date the
/// account already holds. The invoice id is the key the extension is idempotent
/// on: its ledger line is written before the date it authorises, and a line
/// already present means the year is settled, so a redelivery with a fresh
/// event id settles nothing twice even after another invoice replaced
/// `last_invoice`. A subscription that is not active is recorded and does not
/// move the date.
async fn invoice_paid(
    cfg: &DrainConfig,
    store: &Store,
    journal: &Journal,
    object: &Value,
) -> Result<Settled, Transitions> {
    let Some(subscription) = invoice_subscription(object) else {
        return Ok(Settled::Ignored);
    };
    let Some(invoice) = object.get("id").and_then(Value::as_str) else {
        return Ok(Settled::Ignored);
    };
    // The API, not the event: a paid invoice does not prove an active
    // subscription. An unreachable API is an error, which leaves the event for
    // the next pass rather than extending the date on trust. The same answer is
    // the repair path: a missed checkout leaves the subscription naming its
    // account in metadata, and that is how the attachment is made here.
    let subscription_json = retrieve_subscription(cfg, subscription).await?;
    let status = subscription_json
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("");
    let period_end = period_end(&subscription_json);
    let customer = subscription_json.get("customer").and_then(Value::as_str);
    let target = match target_for_subscription(cfg, store, journal, subscription).await? {
        Some(target) => target,
        None => {
            // A missed `checkout.session.completed` leaves no store record, so
            // the session the subscription came from is the repair: the list
            // filter names it, and its `client_reference_id` is the account's or
            // the group's application identifier. A subscription with no
            // reference stays deferred.
            let session = retrieve_session(cfg, subscription).await?;
            let reference = card_reference(&session, &subscription_json);
            let Some(target) = target_for_application(store, reference).await? else {
                return Ok(Settled::Deferred);
            };
            let Some(mut billing) = load_target(store, &target).await? else {
                return Ok(Settled::Deferred);
            };
            attach_subscription(store, &mut billing, subscription, customer).await?;
            target
        }
    };
    let Some(mut billing) = load_target(store, &target).await? else {
        return Ok(Settled::Ignored);
    };
    {
        let stripe = billing.stripe_mut();
        stripe.status = Some(status.to_string());
        stripe.customer = customer.map(str::to_string);
        stripe.current_period_end = period_end;
        stripe.subscription = Some(subscription.to_string());
    }
    if status != "active" {
        billing.save(store, false).await?;
        return Ok(Settled::Applied);
    }
    // The ledger line must carry what the invoice says was paid, on the day it
    // was paid, not the configured price on the day the drain happened to run.
    let (amount_gbp, received_on) = invoice_money(object)?;
    if !invoice_covers(cfg, object, &billing)? {
        // A zero-amount invoice, one in another currency, or one below the
        // target's year is not a payment for this account or body. The member
        // may still have been charged, so the operator is told before the event
        // is settled: the date does not move, no ledger line opens, and the
        // account stays where it was.
        let currency = object
            .get("currency")
            .and_then(Value::as_str)
            .unwrap_or("none");
        let paid = object
            .get("amount_paid")
            .and_then(Value::as_i64)
            .unwrap_or(0);
        let (field, price) = billing.price(cfg);
        notice::alert(
            cfg,
            "stripe",
            "invoice.paid",
            &format!(
                "invoice {invoice} for {} paid {paid} minor units in {currency}; the configured {field} is {price}, so no year was added",
                billing.label()
            ),
            "check the member's payment and access by hand; the invoice was settled and no date was extended",
        )
        .await;
        billing.save(store, false).await?;
        return Ok(Settled::Applied);
    }
    let applied_gbp = invoice_applied(cfg, &billing, &amount_gbp)?;
    // The ledger line is this invoice's durable record and is written before
    // the date it authorises. A line already present means the year is settled:
    // the invoice must not extend again even when its processed-log append
    // failed and a later invoice replaced `last_invoice` (#1089). The line's
    // `paid_until_after` is the date the first pass meant to save, so a pass
    // that died before the save is finished from it rather than extended
    // afresh, and a date a later invoice already carried is not walked back.
    if let Some(line) = Ledger::open(store).by_intent(invoice).await? {
        if let Some(after) = line.paid_until_after.as_deref() {
            if billing.paid_until().is_none_or(|current| current < after) {
                billing
                    .set_paid_until(cfg, store, after.to_string())
                    .await?;
                billing.stripe_mut().last_invoice = Some(invoice.to_string());
                billing.stripe_mut().failed_attempts = 0;
                billing.stripe_mut().next_payment_attempt = None;
                billing.save(store, true).await?;
                billing.sync_copy(store).await?;
                return Ok(Settled::Applied);
            }
        }
        // The date is already there; record what this event learned about the
        // subscription, finish any status-page copy a dying pass missed, and
        // change nothing else.
        billing.save(store, false).await?;
        billing.sync_copy(store).await?;
        return Ok(Settled::Applied);
    }
    // A date saved by a pass from before the ledger-first order, whose append
    // died: the line is the only thing missing, so open it at the date that
    // pass recorded and never extend again.
    if billing.stripe().last_invoice.as_deref() == Some(invoice) {
        append_invoice_ledger(
            store,
            billing.token(),
            billing.paid_until(),
            invoice,
            &amount_gbp,
            &applied_gbp,
            &received_on,
        )
        .await?;
        billing.save(store, false).await?;
        billing.sync_copy(store).await?;
        return Ok(Settled::Applied);
    }
    let date = kyriakon_control_core::payments::billing::extend_paid_until(
        &util::filed_at(),
        billing.paid_until(),
    )?;
    // The line first: a crash after it is finished from `paid_until_after`,
    // never by extending a second time.
    append_invoice_ledger(
        store,
        billing.token(),
        Some(&date),
        invoice,
        &amount_gbp,
        &applied_gbp,
        &received_on,
    )
    .await?;
    billing.set_paid_until(cfg, store, date).await?;
    billing.stripe_mut().last_invoice = Some(invoice.to_string());
    billing.stripe_mut().failed_attempts = 0;
    billing.stripe_mut().next_payment_attempt = None;
    billing.save(store, true).await?;
    billing.sync_copy(store).await?;
    Ok(Settled::Applied)
}

/// Whether a paid invoice is the target's year in pounds. The invoice's own
/// currency and `amount_paid` decide: a Payment Link can be substituted with
/// another target's token, and a zero-amount invoice is still an `invoice.paid`.
/// Both sides are integer pence, so no float rounding decides a year's access.
fn invoice_covers(
    cfg: &DrainConfig,
    object: &Value,
    billing: &BillingTarget,
) -> Result<bool, Transitions> {
    if object.get("currency").and_then(Value::as_str) != Some("gbp") {
        return Ok(false);
    }
    let (field, price) = billing.price(cfg);
    let price = util::pence(price)
        .map_err(|source| Transitions::Stripe(Error::ConfigPrice { field, source }))?;
    if price <= 0 {
        return Err(Transitions::Stripe(Error::PriceNotPositive { field }));
    }
    let paid = object
        .get("amount_paid")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    Ok(paid >= price)
}

/// The part of a card invoice's money that bought time. The year is one year
/// whatever was paid above the price, so only the price is applied and the
/// rest stays refundable as excess.
fn invoice_applied(
    cfg: &DrainConfig,
    billing: &BillingTarget,
    amount_gbp: &str,
) -> Result<String, Transitions> {
    let (field, price) = billing.price(cfg);
    let price = util::pence(price)
        .map_err(|source| Transitions::Stripe(Error::ConfigPrice { field, source }))?;
    let amount = util::pence(amount_gbp)
        .map_err(|source| Transitions::Stripe(Error::InvoiceAmount { source }))?;
    Ok(util::gbp(amount.min(price)))
}

/// What a paid invoice says it paid, in pounds, and the day it was paid. The
/// ledger's amount and date must come from the processor's object rather than
/// the configured price and the drain's clock: a discount, a price change, or
/// an event applied after the tax-year boundary would otherwise be recorded
/// wrong. A missing amount or timestamp is an error, which leaves the event for
/// the next pass rather than writing a guess.
fn invoice_money(object: &Value) -> Result<(String, String), Transitions> {
    let amount = object
        .get("amount_paid")
        .and_then(Value::as_i64)
        .ok_or_else(|| Transitions::Stripe(Error::InvoiceNoAmount))?;
    let paid = object
        .pointer("/status_transitions/paid_at")
        .and_then(Value::as_i64)
        .or_else(|| object.get("created").and_then(Value::as_i64))
        .ok_or_else(|| Transitions::Stripe(Error::InvoiceNoPaidTimestamp))?;
    let when = OffsetDateTime::from_unix_timestamp(paid)
        .map_err(|e| Transitions::context("the invoice's paid timestamp cannot be read", e))?;
    Ok((util::gbp(amount), util::date_string(when.date())))
}

/// The ledger line a paid card invoice opens. Without it a card payment has no
/// `seq`, and the refund path has nothing to reverse. It is keyed by the token
/// the payment is for: an account's own, or the one token a group holds, so a
/// body's card payment is one line like its prepaid one. The invoice id is the
/// dedup key, and `paid_until_after` is the date the line authorises: the
/// caller writes it before that date is saved, so a crash after the append is
/// finished from the line rather than extended again (#1089). Nothing here
/// talks to Stripe: the card rail stays read-only towards it.
async fn append_invoice_ledger(
    store: &Store,
    token: Option<&str>,
    paid_until_after: Option<&str>,
    invoice: &str,
    amount_gbp: &str,
    applied_gbp: &str,
    received_on: &str,
) -> Result<(), Transitions> {
    let Some(token) = token else {
        return Ok(());
    };
    if Ledger::open(store).has_intent(invoice).await? {
        return Ok(());
    }
    let mut line = LedgerLine::empty(token, "payment", "card");
    line.received_on = Some(received_on.to_string());
    line.amount_gbp = Some(amount_gbp.to_string());
    line.applied_gbp = Some(applied_gbp.to_string());
    line.paid_until_after = paid_until_after.map(str::to_string);
    line.intent = Some(invoice.to_string());
    Ledger::open(store).append(line).await?;
    Ok(())
}

/// The current subscription from the Stripe API, through the one script that
/// holds the key. Read-only: the webhook path makes no Stripe writes.
async fn retrieve_subscription(
    cfg: &DrainConfig,
    subscription: &str,
) -> Result<Value, Transitions> {
    if !subscription
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err(Transitions::Stripe(Error::SubscriptionIdShape {
            subscription: subscription.to_string(),
        }));
    }
    let out = spawn_script(
        cfg,
        "stripe-api.sh",
        &["subscription", subscription, &cfg.stripe_api_key],
    )
    .await?;
    if !out.status.success() {
        return Err(Transitions::from(script_error(cfg, "stripe-api.sh", &out)));
    }
    serde_json::from_slice(&out.stdout)
        .map_err(|source| Transitions::Stripe(Error::SubscriptionUnreadable { source }))
}

/// The Checkout Session a subscription came from, read through the same script.
/// The list is filtered by the subscription and bounded to one; an empty list or
/// an unreachable API is an error, so the event stays for the next pass.
async fn retrieve_session(cfg: &DrainConfig, subscription: &str) -> Result<Value, Transitions> {
    if !subscription
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err(Transitions::Stripe(Error::SubscriptionIdShape {
            subscription: subscription.to_string(),
        }));
    }
    let out = spawn_script(
        cfg,
        "stripe-api.sh",
        &["session", subscription, &cfg.stripe_api_key],
    )
    .await?;
    if !out.status.success() {
        return Err(Transitions::from(script_error(cfg, "stripe-api.sh", &out)));
    }
    serde_json::from_slice(&out.stdout)
        .map_err(|source| Transitions::Stripe(Error::SessionUnreadable { source }))
}

/// The account reference a repaired payment carries: the session's own
/// `client_reference_id` first, then the metadata keys a Stripe object can hold
/// it under.
fn card_reference<'a>(session: &'a Value, subscription: &'a Value) -> &'a str {
    let pick = |value: &'a Value| {
        value
            .pointer("/client_reference_id")
            .or_else(|| value.pointer("/metadata/client_reference_id"))
            .or_else(|| value.pointer("/metadata/kyriakon_application"))
            .and_then(Value::as_str)
            .filter(|reference| !reference.is_empty())
    };
    pick(session).or_else(|| pick(subscription)).unwrap_or("")
}

/// `invoice.payment_failed`: record the attempt and the next retry on the
/// account, and nothing else. Stripe's own dunning email is the member's copy;
/// a platform copy would be a second mail about one failed attempt. The date
/// does not move: access is the paid date's, not a failed attempt's.
async fn invoice_payment_failed(
    cfg: &DrainConfig,
    store: &Store,
    journal: &Journal,
    object: &Value,
) -> Result<Settled, Transitions> {
    let Some(subscription) = invoice_subscription(object) else {
        return Ok(Settled::Ignored);
    };
    let Some(target) = target_for_subscription(cfg, store, journal, subscription).await? else {
        return Ok(Settled::Deferred);
    };
    let Some(mut billing) = load_target(store, &target).await? else {
        return Ok(Settled::Ignored);
    };
    let next = object.get("next_payment_attempt").and_then(stamp);
    let attempts = object
        .get("attempt_count")
        .and_then(Value::as_u64)
        .unwrap_or(u64::from(billing.stripe().failed_attempts) + 1);
    {
        let stripe = billing.stripe_mut();
        stripe.failed_attempts = attempts.min(u64::from(u32::MAX)) as u32;
        stripe.next_payment_attempt = next;
    }
    billing.save(store, false).await?;
    Ok(Settled::Applied)
}

/// The Stripe-hosted page for the invoice this event names, when the event
/// carries one that is an https URL on Stripe's own domain. The value goes into
/// a mail body, so anything else is no link at all.
fn hosted_invoice_url(object: &Value) -> Option<&str> {
    let url = object.get("hosted_invoice_url").and_then(Value::as_str)?;
    // A link is one line: whitespace or a control byte would let the event
    // write more of the notice than the URL.
    if !url.bytes().all(|b| b.is_ascii_graphic()) {
        return None;
    }
    let authority = url.strip_prefix("https://")?.split('/').next()?;
    if authority.contains('@') {
        return None;
    }
    let host = authority.split(':').next()?;
    if host == "stripe.com" || host.ends_with(".stripe.com") {
        Some(url)
    } else {
        None
    }
}

/// `invoice.payment_action_required`: the one card event the member must act
/// on, because the bank is waiting for authentication and no retry can settle
/// it. The attempt is recorded and one notice asks them to complete it. The
/// approval email's Payment Link would start another subscription, so the
/// notice names the invoice's own Stripe page, or a support route when the
/// event carries none.
async fn invoice_payment_action_required(
    cfg: &DrainConfig,
    store: &Store,
    journal: &Journal,
    object: &Value,
) -> Result<Settled, Transitions> {
    let Some(subscription) = invoice_subscription(object) else {
        return Ok(Settled::Ignored);
    };
    let Some(target) = target_for_subscription(cfg, store, journal, subscription).await? else {
        return Ok(Settled::Deferred);
    };
    let Some(mut billing) = load_target(store, &target).await? else {
        return Ok(Settled::Ignored);
    };
    let invoice = object
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or("an invoice");
    let attempts = object
        .get("attempt_count")
        .and_then(Value::as_u64)
        .unwrap_or(u64::from(billing.stripe().failed_attempts) + 1);
    {
        let stripe = billing.stripe_mut();
        stripe.failed_attempts = attempts.min(u64::from(u32::MAX)) as u32;
        stripe.next_payment_attempt = object.get("next_payment_attempt").and_then(stamp);
    }
    billing.save(store, false).await?;
    let owner = billing.notice_owner();
    let body = match hosted_invoice_url(object) {
        Some(url) => format!(
            "A card payment for your membership needs you to complete it: the bank has \
             asked for authentication and will not settle it on its own. Complete the \
             payment for this invoice at {url}. Nothing has been deleted and your \
             access has not changed.\n\n\
             Invoice: {invoice}\n\
             Attempts so far: {attempts}\n"
        ),
        None => format!(
            "A card payment for your membership needs you to complete it: the bank has \
             asked for authentication and will not settle it on its own. Reply to this \
             message or write to admin@kyriakon.net and we will help you complete the \
             payment for this invoice. Nothing has been deleted and your access has \
             not changed.\n\n\
             Invoice: {invoice}\n\
             Attempts so far: {attempts}\n"
        ),
    };
    notice::send_account_notice(
        cfg,
        store,
        &owner,
        "payment.action-required",
        &format!("Complete your card payment ({invoice})"),
        &billing.recipient(store).await,
        &body,
    )
    .await?;
    Ok(Settled::Applied)
}

impl BillingTarget {
    /// The account whose `notices.jsonl` records a notice about this target: a
    /// group's notices are its site owner's.
    fn notice_owner(&self) -> String {
        match self {
            BillingTarget::Account(a) => a.username.clone(),
            BillingTarget::Group(g) => g.site_owner.clone(),
        }
    }
}

/// `customer.subscription.updated` and `deleted`: reconcile the status and the
/// period end. A deletion stops renewal and never revokes a paid date.
async fn subscription_changed(
    cfg: &DrainConfig,
    store: &Store,
    journal: &Journal,
    object: &Value,
    deleted: bool,
    created: Option<i64>,
) -> Result<Settled, Transitions> {
    let Some(subscription) = object.get("id").and_then(Value::as_str) else {
        return Ok(Settled::Ignored);
    };
    let Some(target) = target_for_subscription(cfg, store, journal, subscription).await? else {
        return Ok(Settled::Deferred);
    };
    let Some(mut billing) = load_target(store, &target).await? else {
        return Ok(Settled::Ignored);
    };
    let stripe = billing.stripe_mut();
    // Stripe does not promise delivery order. A snapshot older than the newest
    // one already applied is history, not the current state.
    if let (Some(created), Some(last)) = (created, stripe.last_event_at) {
        if created < last {
            return Ok(Settled::Ignored);
        }
    }
    // A canceled subscription is terminal in Stripe; no update reopens it. The
    // guard covers a late event that carries no usable `created`.
    if !deleted && stripe.status.as_deref() == Some("canceled") {
        return Ok(Settled::Ignored);
    }
    let status = if deleted {
        "canceled"
    } else {
        object.get("status").and_then(Value::as_str).unwrap_or("")
    };
    stripe.status = Some(status.to_string());
    // An event that omits the period end is another fact about the same
    // subscription, not a reason to forget the date.
    if let Some(end) = period_end(object) {
        stripe.current_period_end = Some(end);
    }
    // The flag comes from the event: `updated` carries the member's choice, a
    // `deleted` subscription renews nothing, and an event that omits it is
    // another fact about the same subscription rather than a resumption.
    stripe.cancel_at_period_end = deleted
        || object
            .get("cancel_at_period_end")
            .and_then(Value::as_bool)
            .unwrap_or(stripe.cancel_at_period_end);
    if let Some(customer) = object.get("customer").and_then(Value::as_str) {
        stripe.customer = Some(customer.to_string());
    }
    if let Some(created) = created {
        stripe.last_event_at = Some(created);
    }
    billing.save(store, false).await?;
    Ok(Settled::Applied)
}

/// `invoice.upcoming`: record the period end the upcoming invoice names. Stripe
/// sends the annual reminder itself, with its own copy, so the platform sends
/// none; this event is a state fact and nothing more.
async fn invoice_upcoming(
    cfg: &DrainConfig,
    store: &Store,
    journal: &Journal,
    object: &Value,
) -> Result<Settled, Transitions> {
    let Some(subscription) = invoice_subscription(object) else {
        return Ok(Settled::Ignored);
    };
    let Some(target) = target_for_subscription(cfg, store, journal, subscription).await? else {
        return Ok(Settled::Deferred);
    };
    let Some(mut billing) = load_target(store, &target).await? else {
        return Ok(Settled::Ignored);
    };
    billing.stripe_mut().current_period_end = period_end(object);
    billing.save(store, false).await?;
    Ok(Settled::Applied)
}

/// A Stripe unix timestamp as RFC 3339, or `None` where the field is absent or
/// null (an invoice with no next attempt yet).
fn stamp(value: &Value) -> Option<String> {
    let seconds = value.as_i64()?;
    OffsetDateTime::from_unix_timestamp(seconds)
        .ok()?
        .format(&Rfc3339)
        .ok()
}

/// A subscription's or invoice's period end. Newer API versions moved it onto
/// the items, so both shapes are read.
fn period_end(value: &Value) -> Option<String> {
    value
        .get("current_period_end")
        .or_else(|| value.get("period_end"))
        .and_then(stamp)
        .or_else(|| {
            value
                .pointer("/items/data/0/current_period_end")
                .and_then(stamp)
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transitions::test_support::quota_config;
    use serde_json::json;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    /// An active card account whose subscription is the one the invoice names,
    /// written as the approval and checkout paths write it.
    fn card_account(dir: &Path, username: &str, subscription: &str) {
        let account = dir.join(format!("store/accounts/{username}"));
        std::fs::create_dir_all(&account).unwrap();
        std::fs::write(
            account.join("account.json"),
            serde_json::to_vec_pretty(&json!({
                "version": 1, "username": username, "state": "active",
                "decision": "approve", "decided_at": "2026-10-01T09:00:00Z",
                "rail": "card", "no_charge": false,
                "created_at": "2026-10-01T09:00:00Z",
                "payment": {"paid_until": null,
                            "stripe": {"subscription": subscription}}
            }))
            .unwrap(),
        )
        .unwrap();
    }

    /// The enqueuer stands where `sendmail` does and keeps the message, so a
    /// test reads the notice that would have left without sending it.
    fn capture_mail(dir: &Path) {
        std::fs::create_dir_all(dir.join("bin")).unwrap();
        let path = dir.join("bin/enqueuer.sh");
        std::fs::write(
            &path,
            format!("#!/bin/sh\ncat > '{}'\n", dir.join("notice.eml").display()),
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn action_required_event(hosted: Option<&str>) -> Value {
        json!({
            "id": "in_renewal",
            "subscription": "sub_annual",
            "attempt_count": 2,
            "next_payment_attempt": 1790000000,
            "hosted_invoice_url": hosted,
        })
    }

    /// A renewal the bank stops for authentication is completed on the invoice's
    /// own Stripe page. The approval email's Payment Link would start another
    /// subscription, so the notice must not send the member back to it.
    #[tokio::test]
    async fn a_renewal_action_notice_links_the_outstanding_invoice() {
        let dir = std::env::temp_dir().join(format!("stripe-action-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        capture_mail(&dir);
        card_account(&dir, "alice", "sub_annual");
        let cfg = quota_config(&dir);
        let store = Store::new_for_test(&cfg.store_root);
        let journal = Journal::load(&store).await.unwrap();
        let url = "https://invoice.stripe.com/i/acct_test/test_renewal";
        let object = action_required_event(Some(url));

        invoice_payment_action_required(&cfg, &store, &journal, &object)
            .await
            .unwrap();

        let mail = std::fs::read_to_string(dir.join("notice.eml")).unwrap();
        assert!(
            mail.contains(url),
            "the invoice's page is not in the notice: {mail}"
        );
        assert!(
            !mail.contains("approval email") && !mail.contains("new subscription"),
            "the notice points at the reusable Payment Link: {mail}"
        );
        let account = store.account("alice").await.unwrap().unwrap();
        let stripe = account.payment.unwrap().stripe;
        assert_eq!(stripe.failed_attempts, 2);
        assert_eq!(
            stripe.next_payment_attempt.as_deref(),
            Some("2026-09-21T14:13:20Z")
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// With no usable hosted page in the event, the notice gives a support route
    /// rather than anything the member could mistake for a new subscription.
    #[tokio::test]
    async fn a_renewal_action_notice_without_a_link_names_support() {
        let dir = std::env::temp_dir().join(format!("stripe-action-mail-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        capture_mail(&dir);
        card_account(&dir, "alice", "sub_annual");
        let cfg = quota_config(&dir);
        let store = Store::new_for_test(&cfg.store_root);
        let journal = Journal::load(&store).await.unwrap();

        invoice_payment_action_required(&cfg, &store, &journal, &action_required_event(None))
            .await
            .unwrap();

        let mail = std::fs::read_to_string(dir.join("notice.eml")).unwrap();
        assert!(mail.contains("admin@kyriakon.net"), "{mail}");
        assert!(
            !mail.contains("approval email")
                && !mail.contains("new subscription")
                && !mail.contains("stripe.com"),
            "the fallback offers something other than support: {mail}"
        );
        let account = store.account("alice").await.unwrap().unwrap();
        assert_eq!(account.payment.unwrap().stripe.failed_attempts, 2);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Only an https page on Stripe's own domain may be repeated as a link; a
    /// URL on any other host, or one carrying another line, is no link.
    #[test]
    fn only_a_stripe_https_invoice_page_is_a_link() {
        let link =
            |url: &str| hosted_invoice_url(&action_required_event(Some(url))).map(str::to_string);
        assert_eq!(
            link("https://invoice.stripe.com/i/acct_test/test_renewal"),
            Some("https://invoice.stripe.com/i/acct_test/test_renewal".to_string())
        );
        assert_eq!(
            link("https://stripe.com/i/acct_test/test_renewal"),
            Some("https://stripe.com/i/acct_test/test_renewal".to_string())
        );
        for url in [
            "http://invoice.stripe.com/i/acct_test/test_renewal",
            "https://evil.example/i/acct_test/test_renewal",
            "https://notstripe.com/i/acct_test/test_renewal",
            "https://invoice.stripe.com@evil.example/",
            "https://invoice.stripe.com/i/acct_test/test_renewal\nBcc: elsewhere",
        ] {
            assert_eq!(link(url), None, "{url:?} was offered as the invoice page");
        }
    }

    /// A paid invoice as endpoints pinned before `2025-03-31.basil` send it.
    fn legacy_invoice(invoice: &str) -> Value {
        json!({
            "id": invoice,
            "currency": "gbp",
            "amount_paid": 2000,
            "status_transitions": { "paid_at": 1_760_000_000 },
            "subscription": "sub_1088",
        })
    }

    /// The same invoice in the `2025-03-31.basil` shape: the top-level field
    /// is gone and the id lives under the subscription parent.
    fn basil_invoice(invoice: &str) -> Value {
        json!({
            "id": invoice,
            "currency": "gbp",
            "amount_paid": 2000,
            "status_transitions": { "paid_at": 1_760_000_000 },
            "parent": {
                "type": "subscription_details",
                "subscription_details": { "subscription": "sub_1088" }
            },
        })
    }

    #[test]
    fn an_invoice_names_its_subscription_in_both_endpoint_shapes() {
        assert_eq!(
            invoice_subscription(&legacy_invoice("in_1088_legacy")),
            Some("sub_1088")
        );
        assert_eq!(
            invoice_subscription(&basil_invoice("in_1088_basil")),
            Some("sub_1088")
        );
        // A manual invoice has nothing billing it, and a quote parent is not a
        // subscription even when a look-alike block is beside it.
        assert_eq!(
            invoice_subscription(&json!({ "id": "in_manual", "parent": null })),
            None
        );
        assert_eq!(
            invoice_subscription(&json!({
                "id": "in_quote",
                "parent": {
                    "type": "quote_details",
                    "subscription_details": { "subscription": "sub_quote" }
                },
            })),
            None
        );
    }

    /// A card account already attached to `sub_1088`, with no paid year yet.
    fn billing_account() -> Account {
        Account {
            version: 1,
            username: "basil".to_string(),
            state: Standing::Active,
            decision: "approve".to_string(),
            decided_at: "2026-01-01T00:00:00Z".to_string(),
            rail: "card".to_string(),
            no_charge: false,
            created_at: "2026-01-01T00:00:00Z".to_string(),
            hold_until: None,
            payment: Some(store::Payment {
                token_ref: Some("KYR-1088-TEST".to_string()),
                paid_until: None,
                stripe: store::StripeBilling {
                    subscription: Some("sub_1088".to_string()),
                    ..Default::default()
                },
                ..Default::default()
            }),
            legacy_payment: store::FlatPayment::default(),
            outside_address: None,
            certificates: Vec::new(),
            site_served: None,
            capsule_served: None,
            space_used: None,
            upload_keys: Vec::new(),
            mail_key: None,
            rotation: None,
            wkd_refresh: None,
            rotation_notices: Vec::new(),
            suspension_reason: None,
            password_link: None,
            group: None,
            closing_until: None,
            closing_prior_state: None,
            closing_refunded: false,
            closing_stopped_renewal: false,
            grace_until: None,
            notice_stopped: None,
        }
    }

    /// The scripts the drain shells out to: one answers as the Stripe API for
    /// `sub_1088`, the other accepts a notice. Neither is the script's own
    /// self-test: these are process stubs for the transition, which really does
    /// spawn them.
    fn stripe_cfg(name: &str) -> DrainConfig {
        let dir = std::env::temp_dir().join(format!("stripe-1088-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let cfg = quota_config(&dir);
        std::fs::create_dir_all(&cfg.scripts).unwrap();
        for (script, body) in [
            (
                "stripe-api.sh",
                "#!/bin/sh\nprintf '%s' '{\"id\":\"sub_1088\",\"status\":\"active\",\"customer\":\"cus_1088\",\"current_period_end\":1790000000}'\n",
            ),
            // Drain stdin before exiting. A stub that exits without reading can
            // close the pipe while the parent is still writing the message, and
            // the write then fails with EPIPE on a host where the child wins
            // that race (seen on OpenBSD).
            ("enqueuer.sh", "#!/bin/sh\ncat >/dev/null\nexit 0\n"),
        ] {
            let path = std::path::Path::new(&cfg.scripts).join(script);
            std::fs::write(&path, body).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        cfg
    }

    async fn stored_paid_until(store: &Store) -> Option<String> {
        store
            .account("basil")
            .await
            .unwrap()
            .unwrap()
            .payment
            .unwrap()
            .paid_until
    }

    /// The defect: under `2025-03-31.basil` the subscription is only under the
    /// invoice's parent. Each shape must extend the year once, and settle the
    /// same invoice a second time without moving it again.
    #[tokio::test]
    async fn a_paid_invoice_credits_one_year_in_either_endpoint_shape() {
        for (name, invoice) in [
            ("legacy", legacy_invoice("in_1088_legacy")),
            ("basil", basil_invoice("in_1088_basil")),
        ] {
            let cfg = stripe_cfg(name);
            let store = Store::new_for_test(&cfg.store_root);
            store
                .write_account_record(&billing_account())
                .await
                .unwrap();
            let journal = Journal::load(&store).await.unwrap();

            assert!(
                matches!(
                    invoice_paid(&cfg, &store, &journal, &invoice).await,
                    Ok(Settled::Applied)
                ),
                "{name}: the invoice did not settle"
            );
            let credited = stored_paid_until(&store).await;
            assert!(credited.is_some(), "{name}: no year was credited");

            assert!(matches!(
                invoice_paid(&cfg, &store, &journal, &invoice).await,
                Ok(Settled::Applied)
            ));
            assert_eq!(
                stored_paid_until(&store).await,
                credited,
                "{name}: the same invoice credited a second year"
            );
        }
    }

    /// A failed and an action-required invoice carry the same subscription as a
    /// paid one, so both must find the account through the basil parent.
    #[tokio::test]
    async fn basil_failed_and_action_required_invoices_reach_the_subscription() {
        let cfg = stripe_cfg("states");
        let store = Store::new_for_test(&cfg.store_root);
        store
            .write_account_record(&billing_account())
            .await
            .unwrap();
        let journal = Journal::load(&store).await.unwrap();

        let mut failed = basil_invoice("in_1088_failed");
        failed["attempt_count"] = json!(2);
        assert!(matches!(
            invoice_payment_failed(&cfg, &store, &journal, &failed).await,
            Ok(Settled::Applied)
        ));
        assert_eq!(
            store
                .account("basil")
                .await
                .unwrap()
                .unwrap()
                .payment
                .unwrap()
                .stripe
                .failed_attempts,
            2
        );

        let mut action = basil_invoice("in_1088_action");
        action["attempt_count"] = json!(3);
        assert!(matches!(
            invoice_payment_action_required(&cfg, &store, &journal, &action).await,
            Ok(Settled::Applied)
        ));
        assert_eq!(
            store
                .account("basil")
                .await
                .unwrap()
                .unwrap()
                .payment
                .unwrap()
                .stripe
                .failed_attempts,
            3
        );
    }

    /// The event id becomes a filename under `verified/`, so a body that names
    /// a path is refused before the join. Stripe's ids are `evt_` and
    /// alphanumerics.
    #[test]
    fn an_event_id_is_a_name_not_a_path() {
        assert!(event_id_shape("evt_1Nqk9abcdef_XYZ"));
        for id in [
            "",
            "evt_",
            "evt_a/b",
            "evt_..",
            "../evt_a",
            "cs_example",
            "evt_a.b",
            "evt_a b",
            "evt_\u{00e9}",
        ] {
            assert!(!event_id_shape(id), "{id:?} was accepted as an event id");
        }
    }

    /// #1087: a queued paid invoice is matched by the subscription its shape
    /// names. `2025-03-31.basil` moved it under the subscription parent, with a
    /// `type` discriminator; a quote parent is not a subscription, and a manual
    /// parent names none. The legacy top-level field still matches.
    #[tokio::test]
    async fn a_queued_invoice_is_matched_by_subscription_in_either_shape() {
        let dir =
            std::env::temp_dir().join(format!("kyriakon-stripe-queued-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("webhooks")).unwrap();
        let store = Store::new_for_test(dir.to_str().unwrap());
        let body = |object: Value| {
            serde_json::to_vec(&serde_json::json!({
                "id": "evt_queued",
                "type": "invoice.paid",
                "data": {"object": object},
            }))
            .unwrap()
        };
        let write = |bytes: &[u8]| {
            std::fs::write(dir.join("webhooks/evt_queued.body"), bytes).unwrap();
        };

        // The basil shape, for this target and then for another one.
        write(&body(serde_json::json!({
            "id": "in_basil",
            "parent": {
                "type": "subscription_details",
                "subscription_details": {"subscription": "sub_example"},
            },
        })));
        assert!(queued_payment_for(&store, Some("sub_example"))
            .await
            .unwrap());
        assert!(!queued_payment_for(&store, Some("sub_other")).await.unwrap());

        write(&body(serde_json::json!({
            "id": "in_basil_other",
            "parent": {
                "type": "subscription_details",
                "subscription_details": {"subscription": "sub_other"},
            },
        })));
        assert!(!queued_payment_for(&store, Some("sub_example"))
            .await
            .unwrap());

        // A quote parent is not a subscription even with a lookalike block.
        write(&body(serde_json::json!({
            "id": "in_quote",
            "parent": {
                "type": "quote_details",
                "subscription_details": {"subscription": "sub_example"},
            },
        })));
        assert!(!queued_payment_for(&store, Some("sub_example"))
            .await
            .unwrap());

        // The pre-basil shape keeps matching.
        write(&body(serde_json::json!({
            "id": "in_legacy",
            "subscription": "sub_example",
        })));
        assert!(queued_payment_for(&store, Some("sub_example"))
            .await
            .unwrap());

        std::fs::remove_dir_all(&dir).unwrap();
    }
}
