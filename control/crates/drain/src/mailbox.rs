//! The `apply@kyriakon.net` spool: the fallback route for a key that will not
//! fit a status 10 answer.
//!
//! `smtpd` delivers this address to a plaintext Maildir rather than the LMTP
//! path, because the drain has to read the key to file it and zero-access mail
//! is exactly what it cannot read. Each pass reads `mail/new`, files whatever
//! key the message carries against the draft named in its subject, and deletes
//! the message. A message that carries no key block, no token, or a token that
//! names no live draft is dropped unanswered. A live draft is the only thing
//! that names an address to reply to: smtpd authenticates neither the envelope
//! sender nor the From header, so a stranger's From is never a reply target and
//! the address cannot become a backscatter source.
//!
//! The parser is deliberately small: headers, multipart, and the two transfer
//! encodings a mail client uses for an armoured block. Anything it cannot read
//! has no key block, and is dropped rather than answered.
//!
//! The `bounce@kyriakon.net` spool is read here too. A delivery-status report
//! for a notice is a machine message with no key. The drain records it on the
//! notice line and alerts the operator; it does not stop the grace clock,
//! because the report is unauthenticated inbound mail and only the operator can
//! judge it.

use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;

use time::OffsetDateTime;
use tokio::io::AsyncReadExt;

use crate::transitions::Error as Transitions;
use kyriakon_control_core::config::DrainConfig;
use kyriakon_control_core::config::HOST;
use kyriakon_control_core::mail::bounce;
use kyriakon_control_core::mail::keycheck;
use kyriakon_control_core::mail::notice;
use kyriakon_control_core::mail::pgp;
use kyriakon_control_core::store::draft::{self, Draft};
use kyriakon_control_core::store::journal::Journal;
use kyriakon_control_core::store::Store;

/// A spool file or a delivery report the mailbox pass could not use.
#[derive(Debug)]
pub enum Error {
    /// A spool directory, entry or message could not be read.
    Read {
        path: PathBuf,
        source: std::io::Error,
    },
    /// A spool message could not be removed.
    Remove {
        path: PathBuf,
        source: std::io::Error,
    },
    /// A delivery report says no lifecycle notice reached the account.
    NoticeNeverReached {
        username: String,
        notice: String,
        to: String,
        status: String,
    },
    /// The draft moved between the scan and the lock, so this pass inspected
    /// the wrong blocks for what the locked assignment wants.
    KeyNotInspected,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Read { path, source } => {
                write!(f, "cannot read {}: {source}", path.display())
            }
            Error::Remove { path, source } => {
                write!(f, "cannot remove {}: {source}", path.display())
            }
            Error::NoticeNeverReached {
                username,
                notice,
                to,
                status,
            } => write!(
                f,
                "a delivery report says no lifecycle notice reached {username}: notice {notice} to \
                 {to} reported {status}. The sweep continues; run `kyriakon-admin notice stop \
                 {username}` to hold the account if the address is dead."
            ),
            Error::KeyNotInspected => f.write_str(
                "the draft moved after its keys were inspected; the message is left for the next \
                 pass",
            ),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Read { source, .. } | Error::Remove { source, .. } => Some(source),
            Error::NoticeNeverReached { .. } | Error::KeyNotInspected => None,
        }
    }
}

/// One reply per address per day. Only a live draft's recorded address is ever
/// answered, and a day is long enough that a second mail from the same
/// applicant is not answered twice and short enough that a genuine retry the
/// next day is.
const REPLY_INTERVAL_SECONDS: i64 = 24 * 60 * 60;
const REPLY_SUBJECT: &str = "Your Kyriakon application key";

/// Read the spool and act on every message in it. A failure on one message is
/// reported and the rest still run; the message that failed is left for the next
/// pass, so a transient store error loses nothing.
pub async fn run(cfg: &DrainConfig, store: &Store, journal: &Journal) -> Result<(), Transitions> {
    let dir = std::path::Path::new(&cfg.mail_dir);
    let mut entries = match tokio::fs::read_dir(dir).await {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(Error::Read {
                path: dir.to_path_buf(),
                source: e,
            }
            .into())
        }
    };
    while let Some(entry) = entries.next_entry().await.map_err(|source| Error::Read {
        path: dir.to_path_buf(),
        source,
    })? {
        let path = entry.path();
        if !entry.file_type().await.is_ok_and(|t| t.is_file()) {
            continue;
        }
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with('.') {
            continue;
        }
        let text = match tokio::fs::read(&path).await {
            Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
            Err(e) => {
                crate::transitions::report_failure(
                    cfg,
                    store,
                    journal,
                    name.as_ref(),
                    "mail",
                    &Transitions::from(Error::Read { path, source: e }),
                )
                .await;
                continue;
            }
        };
        if let Err(e) = one(cfg, store, &text).await {
            crate::transitions::report_failure(cfg, store, journal, name.as_ref(), "mail", &e)
                .await;
            continue;
        }
        if let Err(e) = tokio::fs::remove_file(&path).await {
            crate::transitions::report_failure(
                cfg,
                store,
                journal,
                name.as_ref(),
                "mail",
                &Transitions::from(Error::Remove { path, source: e }),
            )
            .await;
        }
    }
    Ok(())
}

/// Act on one message. `Ok` means it has been dealt with and may be deleted,
/// whether that was files, refuse or ignore. A live token files the key once the
/// draft's address page has been answered; the token is the capability, so the
/// From header and the envelope sender are not read. Before that page the key is
/// dropped, because filing it would let the capsule skip the key page the
/// applicant never saw. A message with no token, or one whose token names no live
/// draft, has no address to answer: it is dropped.
async fn one(cfg: &DrainConfig, store: &Store, raw: &str) -> Result<(), Transitions> {
    let message = Message::parse(raw);
    let blocks = pgp::labelled_blocks(&message.body);
    if blocks.is_empty() {
        return Ok(());
    }
    let Some(token) = token_in_subject(&message.subject) else {
        return Ok(());
    };
    // The live draft is scanned before anything is inspected: a message for a
    // token that names nothing, before the address page, or one the assignment
    // cannot pair with a mailbox starts no helper at all.
    let Some(peek) = draft::load(store, &token).await? else {
        return Ok(());
    };
    let mut inspected: Vec<Option<keycheck::Inspected>> = blocks.iter().map(|_| None).collect();
    if peek.answers.contains_key("address_outside") {
        if let Ok(keys) = assign(&blocks, &peek) {
            let selected: Vec<usize> = keys.iter().map(|(_, index)| *index).collect();
            // One budget for the whole mailed submission: ten keys must not
            // hold the pass for ten helper deadlines.
            let inspected_blocks = keycheck::inspect_blocks_within(
                selected.iter().map(|index| blocks[*index].1.as_str()),
                keycheck::INSPECTION_BUDGET,
            )
            .await;
            keycheck::report_helper_errors(&inspected_blocks);
            for (index, block) in selected.into_iter().zip(inspected_blocks) {
                if let Some(slot) = inspected.get_mut(index) {
                    *slot = Some(block);
                }
            }
        }
    }
    // The read, the checks and the save are one step under the draft lock: the
    // capsule advances the same record, and two unsynchronised writers would
    // lose one of the two. The inspection above is the peek; the lock re-runs
    // the assignment and asks for another pass if the draft moved under it.
    let mailed = match store
        .update_draft::<Mailed, kyriakon_control_core::store::Error>(&token, move |draft| {
            // The token in the Subject is the capability: smtpd authenticates
            // neither the envelope sender nor the From header, so a mailed key
            // is not tied to the sender. Wait for the address page, though: a
            // key mailed before it would be filed unseen and the capsule would
            // skip the key page, so the applicant would never see or replace it.
            if !draft.answers.contains_key("address_outside") {
                return Ok((
                    Mailed {
                        recorded: None,
                        outcome: MailedOutcome::AwaitAddress,
                    },
                    false,
                ));
            }
            // The only address a reply may go to: the one this live draft
            // recorded. A stranger's From is never a reply target, which keeps
            // the address from being a backscatter source.
            let recorded = draft
                .answers
                .get("address_outside")
                .filter(|address| !address.is_empty())
                .cloned();
            let keys = match assign(&blocks, draft) {
                Ok(keys) => keys,
                Err(missing) => {
                    return Ok((
                        Mailed {
                            recorded,
                            outcome: MailedOutcome::Missing(missing_body(&missing.0)),
                        },
                        false,
                    ))
                }
            };
            // The locked assignment can select a block the peek did not see if
            // the draft advanced between the two. Inspecting it here would run
            // the helper under the lock, so leave the message for the next pass.
            if keys
                .iter()
                .any(|(_, index)| inspected.get(*index).and_then(Option::as_ref).is_none())
            {
                return Ok((
                    Mailed {
                        recorded: None,
                        outcome: MailedOutcome::Retry,
                    },
                    false,
                ));
            }
            // A mailed key takes the same refusal as the typed form: approval
            // would otherwise write the keyring and provision the account before
            // the publish gate refused, leaving the member half-created.
            for (mailbox, index) in &keys {
                let refusal = inspected
                    .get(*index)
                    .and_then(Option::as_ref)
                    .and_then(keycheck::Inspected::refusal);
                if let Some(why) = refusal {
                    return Ok((
                        Mailed {
                            recorded,
                            outcome: MailedOutcome::Bad(format!(
                                "The key for {mailbox} cannot be used:\n{why}\n"
                            )),
                        },
                        false,
                    ));
                }
            }
            // A draft holds one key per mailbox, and a person's key is filed
            // under no mailbox, so it takes the account's name - the same
            // localpart a mailed key lands on. A second key for a mailbox that
            // already holds one is refused rather than replacing it: smtpd
            // cannot authenticate the sender, so the refusal is the control, as
            // it is on the Titan route. A replacement for a live mailbox goes
            // through the account's rotation instead.
            let username = draft
                .answers
                .get("username")
                .map(String::as_str)
                .unwrap_or_default();
            fn localpart<'a>(username: &'a str, mailbox: &'a str) -> &'a str {
                if mailbox.is_empty() {
                    username
                } else {
                    mailbox
                }
            }
            let (refused, fresh): (Vec<_>, Vec<_>) = keys.into_iter().partition(|(mailbox, _)| {
                draft
                    .mail_keys
                    .iter()
                    .any(|k| localpart(username, &k.mailbox) == localpart(username, mailbox))
            });
            let body = draft.answers.get("whose").map(String::as_str) == Some("body");
            let domain = draft
                .answers
                .get("body_domain")
                .cloned()
                .unwrap_or_default();
            for (mailbox, index) in fresh {
                let address = if body {
                    if domain.is_empty() {
                        mailbox.clone()
                    } else {
                        format!("{mailbox}@{domain}")
                    }
                } else {
                    format!("{mailbox}@kyriakon.net")
                };
                let Some(keycheck::Inspected::Checked(checked)) =
                    inspected.get(index).and_then(Option::as_ref)
                else {
                    // The retry and refusal loops returned for every block the
                    // peek did not inspect, so this is unreachable; skip rather
                    // than run the helper with the draft lock held.
                    continue;
                };
                draft.mail_keys.push(keycheck::mail_key_from_checked(
                    mailbox.clone(),
                    &address,
                    checked,
                ));
            }
            let refused = refused.into_iter().map(|(mailbox, _)| mailbox).collect();
            Ok((
                Mailed {
                    recorded,
                    outcome: MailedOutcome::Filed(refused),
                },
                true,
            ))
        })
        .await
    {
        Ok(Some(mailed)) => mailed,
        // The token names no live draft: no address to answer.
        Ok(None) => return Ok(()),
        Err(e) => return Err(Transitions::from(e)),
    };
    match mailed.outcome {
        // No address page yet: there is no recorded address to answer, and the
        // capsule still asks for the key.
        MailedOutcome::AwaitAddress => Ok(()),
        MailedOutcome::Missing(body) => {
            reply_or_drop(cfg, store, mailed.recorded.as_deref(), &body).await
        }
        MailedOutcome::Bad(body) => {
            reply_or_drop(cfg, store, mailed.recorded.as_deref(), &body).await
        }
        MailedOutcome::Filed(refused) if !refused.is_empty() => {
            let body = format!(
                "A key for {} is already filed against this application. \
                 The approval mail names who to contact if it is wrong.\n",
                refused.join(", ")
            );
            reply_or_drop(cfg, store, mailed.recorded.as_deref(), &body).await
        }
        MailedOutcome::Filed(_) => Ok(()),
        // Nothing was written and the spool file stays; the next pass re-peeks
        // and inspects the block this one did not.
        MailedOutcome::Retry => Err(Transitions::from(Error::KeyNotInspected)),
    }
}

/// What one mailed key did. The draft is out of the closure by the time the
/// reply is sent, because a reply is not something to hold the draft lock for.
struct Mailed {
    recorded: Option<String>,
    outcome: MailedOutcome,
}

enum MailedOutcome {
    AwaitAddress,
    Missing(String),
    Bad(String),
    Filed(Vec<String>),
    Retry,
}

/// Send a reply only to the address the live draft recorded. There is nothing
/// else to answer: smtpd authenticates neither an inbound envelope sender nor
/// the From header, so a stranger's From is never a reply target.
async fn reply_or_drop(
    cfg: &DrainConfig,
    store: &Store,
    to: Option<&str>,
    body: &str,
) -> Result<(), Transitions> {
    match to {
        Some(to) => reply(cfg, store, to, body).await,
        None => Ok(()),
    }
}

/// One message: the headers it needs, and the decoded body.
pub struct Message {
    pub subject: String,
    pub body: String,
}

impl Message {
    /// Parse a raw message. A message with no blank line has an empty body,
    /// which carries no key and is therefore ignored rather than an error.
    pub fn parse(raw: &str) -> Message {
        let raw = raw.replace("\r\n", "\n");
        let (headers, body) = match raw.split_once("\n\n") {
            Some((h, b)) => (h, b),
            None => (raw.as_str(), ""),
        };
        Message {
            subject: header(headers, "subject").unwrap_or_default(),
            body: decode_body(headers, body),
        }
    }
}

/// The first status token in a subject, matched case-insensitively. A token is
/// 26 characters from one alphabet, so the first run that validates is it.
pub fn token_in_subject(subject: &str) -> Option<String> {
    let lower = subject.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    for start in 0..bytes.len() {
        if start + 26 > bytes.len() {
            break;
        }
        if !lower.is_char_boundary(start) || !lower.is_char_boundary(start + 26) {
            continue;
        }
        let candidate = &lower[start..start + 26];
        if kyriakon_control_core::store::is_status_token(candidate) {
            return Some(candidate.to_string());
        }
    }
    None
}

/// The mailboxes a multi-mailbox message failed to label, which is what the
/// reply names.
#[derive(Debug, PartialEq, Eq)]
struct Unlabelled(Vec<String>);

impl std::fmt::Display for Unlabelled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "unlabelled mailboxes: {}", self.0.join(", "))
    }
}

impl std::error::Error for Unlabelled {}

/// Pair each block with the draft's mailbox. A body with more than one mailbox
/// needs a label above each block; a person's single key does not. `Err` names
/// the mailboxes the message failed to label, which is what the reply says.
fn assign(
    blocks: &[(Option<String>, String)],
    draft: &Draft,
) -> Result<Vec<(String, usize)>, Unlabelled> {
    let body = draft.answers.get("whose").map(String::as_str) == Some("body");
    let domain = draft
        .answers
        .get("body_domain")
        .cloned()
        .unwrap_or_default();
    let names: Vec<String> = if body {
        kyriakon_control_core::flow::questions::account_names(&draft.answers)
            .map_err(|e| Unlabelled(vec![e.to_string()]))?
    } else {
        draft
            .answers
            .get("username")
            .filter(|n| !n.is_empty())
            .cloned()
            .into_iter()
            .collect()
    };
    if names.is_empty() {
        return Ok(Vec::new());
    }
    // One mailbox takes the first block, labelled or not. The spec says the
    // drain takes the first block from the message body; a second block is not
    // something a single-mailbox applicant needs to label.
    if names.len() == 1 {
        return Ok(vec![(names[0].clone(), 0)]);
    }

    let mut assigned: Vec<(String, usize)> = Vec::new();
    let mut covered = vec![false; names.len()];
    for (block_index, (label, _block)) in blocks.iter().enumerate() {
        let Some(label) = label.as_deref() else {
            continue;
        };
        let index = names
            .iter()
            .enumerate()
            .find(|(index, name)| !covered[*index] && name_in_label(label, name, &domain))
            .map(|(index, _)| index);
        if let Some(index) = index {
            covered[index] = true;
            assigned.push((names[index].clone(), block_index));
        }
    }
    if assigned.len() != blocks.len() {
        let missing: Vec<String> = names
            .into_iter()
            .zip(covered)
            .filter_map(|(name, seen)| (!seen).then_some(name))
            .collect();
        return Err(Unlabelled(missing));
    }
    Ok(assigned)
}

/// A label names a mailbox when one of its words is the whole address or the
/// whole localpart. A word, not a suffix: with `ann` and `joann` in the body,
/// `joann@example.invalid` must not name Ann.
fn name_in_label(label: &str, name: &str, domain: &str) -> bool {
    let lower = label.to_ascii_lowercase();
    let name = name.to_ascii_lowercase();
    let address = (!domain.is_empty()).then(|| format!("{name}@{}", domain.to_ascii_lowercase()));
    lower
        .split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@')))
        .any(|token| {
            // A label that ends a sentence carries the full stop into the
            // token; trim it so the address still matches.
            let token = token.trim_end_matches('.');
            token == name || address.as_deref() == Some(token)
        })
}

/// Send one reply unless this sender already had one today. The timestamp is
/// written before the enqueuer runs, so a crash or a failed send cannot produce
/// a second reply on the next pass.
async fn reply(
    cfg: &DrainConfig,
    store: &Store,
    sender: &str,
    body: &str,
) -> Result<(), Transitions> {
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let mut sent: BTreeMap<String, i64> = match store.mail_replies_text().await? {
        Some(text) => serde_json::from_str(&text).unwrap_or_default(),
        None => BTreeMap::new(),
    };
    sent.retain(|_, at| now.saturating_sub(*at) < REPLY_INTERVAL_SECONDS);
    if sent.contains_key(sender) {
        return Ok(());
    }
    sent.insert(sender.to_string(), now);
    let bytes = serde_json::to_vec_pretty(&sent).map_err(|source| Transitions::Json {
        context: "encode the reply log",
        source,
    })?;
    store
        .write_mail_replies(&bytes)
        .await
        .map_err(Transitions::from)?;
    notice::enqueue(cfg, sender, REPLY_SUBJECT, body)
        .await
        .map_err(Transitions::from)
}

fn missing_body(missing: &[String]) -> String {
    if missing.is_empty() {
        return format!(
            "The key was not filed: the message carries more key blocks than \
             mailboxes. Mail one key for one mailbox, or start again here:\n\n\
             gemini://{HOST}/apply\n"
        );
    }
    format!(
        "The key was not filed. These mailboxes have no key labelled with their \
         name: {}.\n\n\
         Put the mailbox address on the line above each key block and mail it \
         again, or start again here:\n\n\
         gemini://{HOST}/apply\n",
        missing.join(", "),
    )
}

/// How deep a MIME tree may nest before it is treated as carrying no text. A
/// message is unauthenticated input from a stranger; without a bound, a message
/// built from a few hundred bytes of boundaries recurses until the worker's
/// stack overflows and takes the drain down with it.
const MAX_MIME_DEPTH: usize = 8;

/// The message body with its transfer encoding undone and the text part chosen
/// from a multipart. Unknown encodings are read as they are, which loses no key
/// block that was sent as text.
fn decode_body(headers: &str, body: &str) -> String {
    decode_body_at(headers, body, 0)
}

fn decode_body_at(headers: &str, body: &str, depth: usize) -> String {
    if depth > MAX_MIME_DEPTH {
        return String::new();
    }
    let content_type = header(headers, "content-type").unwrap_or_default();
    let lower = content_type.to_ascii_lowercase();
    if lower.starts_with("multipart/") {
        let Some(boundary) = parameter(&content_type, "boundary") else {
            return String::new();
        };
        let marker = format!("--{boundary}");
        let mut fallback = None;
        for part in body.split(&marker) {
            let part = part.trim_start_matches('\n');
            if part.starts_with("--") {
                continue;
            }
            let Some((part_headers, part_body)) = part.split_once("\n\n") else {
                continue;
            };
            let part_type = header(part_headers, "content-type")
                .unwrap_or_default()
                .to_ascii_lowercase();
            let decoded = decode_body_at(part_headers, part_body, depth + 1);
            if part_type.starts_with("text/plain") {
                return decoded;
            }
            // A nested multipart can hold the text/plain; keep what it found
            // rather than discarding it because its own type is not text/*.
            if fallback.is_none()
                && !decoded.is_empty()
                && (part_type.starts_with("text/") || part_type.starts_with("multipart/"))
            {
                fallback = Some(decoded);
            }
        }
        return fallback.unwrap_or_default();
    }

    match header(headers, "content-transfer-encoding")
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "base64" => pgp::base64_decode(body)
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
            .unwrap_or_default(),
        "quoted-printable" => quoted_printable(body),
        _ => body.to_string(),
    }
}

fn quoted_printable(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'=' {
            out.push(bytes[i]);
            i += 1;
            continue;
        }
        if bytes.get(i + 1) == Some(&b'\n') {
            i += 2;
            continue;
        }
        if bytes.get(i + 1) == Some(&b'\r') && bytes.get(i + 2) == Some(&b'\n') {
            i += 3;
            continue;
        }
        match (
            bytes.get(i + 1).and_then(|b| hex(*b)),
            bytes.get(i + 2).and_then(|b| hex(*b)),
        ) {
            (Some(high), Some(low)) => {
                out.push(high * 16 + low);
                i += 3;
            }
            _ => {
                out.push(b'=');
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// A header's value, folded lines joined, matched case-insensitively.
fn header(headers: &str, name: &str) -> Option<String> {
    let mut unfolded: Vec<String> = Vec::new();
    for line in headers.lines() {
        if line.starts_with(' ') || line.starts_with('\t') {
            if let Some(last) = unfolded.last_mut() {
                last.push(' ');
                last.push_str(line.trim());
            }
        } else {
            unfolded.push(line.to_string());
        }
    }
    unfolded.iter().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.trim()
            .eq_ignore_ascii_case(name)
            .then(|| value.trim().to_string())
    })
}

/// A `; name=value` parameter, quoted or bare.
fn parameter(value: &str, name: &str) -> Option<String> {
    value.split(';').skip(1).find_map(|part| {
        let (key, value) = part.split_once('=')?;
        if !key.trim().eq_ignore_ascii_case(name) {
            return None;
        }
        let value = value.trim().trim_matches('"');
        (!value.is_empty()).then(|| value.to_string())
    })
}

/// One report is a DSN; a message larger than this is not, and reading it whole
/// would let a stranger make the drain allocate unbounded bytes.
const MAX_REPORT_BYTES: u64 = 256 * 1024;

/// Read the bounce spool and record every delivery-status report in it. `smtpd`
/// delivers `bounce@kyriakon.net` here because every notice leaves with that
/// envelope sender; the drain reads the report and marks the notice it names.
///
/// A message that is not a permanent-failure DSN is removed without a record:
/// the mailbox is for reports and nothing else, and leaving it would make the
/// next pass read it again. A report that no notice matches is removed for the
/// same reason. A read, store or latch failure keeps its file and sets the
/// returned flag to `false`, so the caller skips the deletion sweep this pass
/// and retries rather than settling on a state it could not write.
pub async fn bounces(
    cfg: &DrainConfig,
    store: &Store,
    journal: &Journal,
) -> Result<bool, Transitions> {
    let dir = std::path::Path::new(&cfg.bounce_dir);
    let mut settled = true;
    let mut entries = match tokio::fs::read_dir(dir).await {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(true),
        Err(e) => {
            return Err(Error::Read {
                path: dir.to_path_buf(),
                source: e,
            }
            .into())
        }
    };
    while let Some(entry) = entries.next_entry().await.map_err(|source| Error::Read {
        path: dir.to_path_buf(),
        source,
    })? {
        let path = entry.path();
        if !entry.file_type().await.is_ok_and(|t| t.is_file()) {
            continue;
        }
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with('.') {
            continue;
        }
        let text = match read_bounded(&path).await {
            Ok(text) => text,
            Err(e) => {
                crate::transitions::report_failure(
                    cfg,
                    store,
                    journal,
                    name.as_ref(),
                    "mail",
                    &Transitions::from(Error::Read { path, source: e }),
                )
                .await;
                settled = false;
                continue;
            }
        };
        let mut file_settled = true;
        if let Some(report) = bounce::parse(&text) {
            match bounce::record(store, &report).await {
                Ok(usernames) => {
                    for username in &usernames {
                        // A report on a receipt or a renewal is recorded, but it
                        // is not the lifecycle condition: only a permanent
                        // failure at every address a lifecycle notice went to is
                        // worth an operator's decision. The report is still
                        // evidence, not a decision: smtpd authenticates neither
                        // its sender nor its headers, so anyone can quote a
                        // notice's Message-ID.
                        match bounce::every_address_failed(store, username).await {
                            Ok(true) => match bounce::last_failure(store, username).await {
                                Ok(Some(failed)) => {
                                    // The failed notice's own id makes this a new
                                    // event for a recurrence; the journal dedups
                                    // the identical text, so a second lifecycle
                                    // notice bouncing must not be silent.
                                    let status = failed
                                        .delivery
                                        .as_ref()
                                        .map(|delivery| delivery.status.clone())
                                        .unwrap_or_default();
                                    crate::transitions::report_failure(
                                        cfg,
                                        store,
                                        journal,
                                        &format!("notice-{username}"),
                                        "notice",
                                        &Transitions::from(Error::NoticeNeverReached {
                                            username: username.clone(),
                                            notice: failed.id,
                                            to: failed.to,
                                            status,
                                        }),
                                    )
                                    .await;
                                }
                                Ok(None) => {}
                                Err(e) => {
                                    crate::transitions::report_failure(
                                        cfg,
                                        store,
                                        journal,
                                        name.as_ref(),
                                        "mail",
                                        &Transitions::from(e),
                                    )
                                    .await;
                                    file_settled = false;
                                }
                            },
                            Ok(false) => {}
                            Err(e) => {
                                crate::transitions::report_failure(
                                    cfg,
                                    store,
                                    journal,
                                    name.as_ref(),
                                    "mail",
                                    &Transitions::from(e),
                                )
                                .await;
                                file_settled = false;
                            }
                        }
                    }
                }
                Err(e) => {
                    crate::transitions::report_failure(
                        cfg,
                        store,
                        journal,
                        name.as_ref(),
                        "mail",
                        &Transitions::from(e),
                    )
                    .await;
                    file_settled = false;
                }
            }
        }
        if !file_settled {
            // Marking the notice lines again is idempotent; what must land is
            // the record and the operator alert, so the spool file stays.
            settled = false;
            continue;
        }
        if let Err(e) = tokio::fs::remove_file(&path).await {
            crate::transitions::report_failure(
                cfg,
                store,
                journal,
                name.as_ref(),
                "mail",
                &Transitions::from(Error::Remove { path, source: e }),
            )
            .await;
        }
    }
    Ok(settled)
}

/// A report's first 256 KiB, which is far more than a DSN's headers and status
/// fields need. The returned original can be a whole message, and its size is
/// the sender's to choose.
async fn read_bounded(path: &std::path::Path) -> std::io::Result<String> {
    let mut file = tokio::fs::File::open(path).await?;
    let mut bytes = Vec::new();
    (&mut file)
        .take(MAX_REPORT_BYTES)
        .read_to_end(&mut bytes)
        .await?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    const BEGIN: &str = "-----BEGIN PGP PUBLIC KEY BLOCK-----";
    const KEY: &str = "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n\
mAYEAAAAABK4BgQAAAAAEg==\n-----END PGP PUBLIC KEY BLOCK-----\n";

    #[test]
    fn a_plain_message_carries_its_headers_and_key() {
        let raw = format!(
            "From: Applicant <applicant@example.invalid>\nSubject: 0123456789abcdefghjkmnpqrs\n\n{KEY}"
        );
        let message = Message::parse(&raw);
        assert_eq!(
            token_in_subject(&message.subject).as_deref(),
            Some("0123456789abcdefghjkmnpqrs")
        );
        let blocks = pgp::labelled_blocks(&message.body);
        assert_eq!(blocks.len(), 1);
        assert!(blocks[0].1.contains(BEGIN));
    }

    #[test]
    fn a_folded_subject_and_an_upper_case_token_are_read() {
        let raw =
            "From: applicant@example.invalid\nSubject: Re:\n 0123456789ABCDEFGHJKMNPQRS\n\nhello\n";
        let message = Message::parse(raw);
        assert_eq!(message.subject, "Re: 0123456789ABCDEFGHJKMNPQRS");
        assert_eq!(
            token_in_subject(&message.subject).as_deref(),
            Some("0123456789abcdefghjkmnpqrs")
        );
    }

    #[test]
    fn a_quoted_printable_block_is_decoded() {
        let raw = "From: a@example.invalid\nSubject: x\n\
Content-Type: text/plain\nContent-Transfer-Encoding: quoted-printable\n\n\
-----BEGIN PGP PUBLIC KEY BLOCK-----=0A=0A\
mAYEAAAAABK4BgQAAAAAEg=3D=3D=0A\
-----END PGP PUBLIC KEY BLOCK-----=0A";
        let message = Message::parse(raw);
        assert!(message
            .body
            .contains("-----BEGIN PGP PUBLIC KEY BLOCK-----"));
        assert!(message.body.contains("mAYEAAAAABK4BgQAAAAAEg=="));
    }

    #[test]
    fn a_multipart_uses_the_text_plain_part() {
        let raw = "From: a@example.invalid\nSubject: x\n\
MIME-Version: 1.0\n\
Content-Type: multipart/alternative; boundary=\"line\"\n\n\
--line\nContent-Type: text/html\n\n<p>not this</p>\n\
--line\nContent-Type: text/plain\nContent-Transfer-Encoding: base64\n\n\
aGVsbG8=\n--line--\n";
        let message = Message::parse(raw);
        assert_eq!(message.body.trim(), "hello");
    }

    #[test]
    fn a_label_names_the_mailbox_above_its_block() {
        let text = format!("secretary@parish.example\n{KEY}\nhall@parish.example\n{KEY}");
        let blocks = pgp::labelled_blocks(&text);
        assert_eq!(blocks.len(), 2);
        assert_eq!(blocks[0].0.as_deref(), Some("secretary@parish.example"));
        assert_eq!(blocks[1].0.as_deref(), Some("hall@parish.example"));
    }

    #[test]
    fn an_unlabelled_block_or_one_for_another_mailbox_names_what_is_missing() {
        let mut draft = Draft::new("0123456789abcdefghjkmnpqrs".to_string());
        draft.answers.insert("whose".into(), "body".into());
        draft
            .answers
            .insert("body_domain".into(), "parish.example".into());
        draft
            .answers
            .insert("body_account_names".into(), "secretary\nhall".into());
        let blocks = pgp::labelled_blocks(KEY);
        assert_eq!(
            assign(&blocks, &draft).unwrap_err(),
            Unlabelled(vec!["secretary".to_string(), "hall".to_string()])
        );
        let blocks = pgp::labelled_blocks(&format!("secretary@parish.example\n{KEY}"));
        let assigned = assign(&blocks, &draft).unwrap();
        assert_eq!(assigned[0].0, "secretary");
    }

    #[test]
    fn a_person_key_needs_no_label() {
        let mut draft = Draft::new("0123456789abcdefghjkmnpqrs".to_string());
        draft.answers.insert("username".into(), "secretary".into());
        let blocks = pgp::labelled_blocks(KEY);
        let assigned = assign(&blocks, &draft).unwrap();
        assert_eq!(assigned[0].0, "secretary");
    }

    #[test]
    fn a_single_mailbox_takes_the_first_block_when_two_arrive() {
        let mut draft = Draft::new("0123456789abcdefghjkmnpqrs".to_string());
        draft.answers.insert("username".into(), "secretary".into());
        let blocks = pgp::labelled_blocks(&format!("{KEY}\n{KEY}"));
        let assigned = assign(&blocks, &draft).unwrap();
        assert_eq!(assigned.len(), 1, "one mailbox, one key");
        assert_eq!(assigned[0].0, "secretary");
    }

    #[test]
    fn a_nested_multipart_keeps_the_text_plain_it_finds() {
        let raw = format!(
            "From: a@example.invalid\nSubject: x\nMIME-Version: 1.0\n\
             Content-Type: multipart/mixed; boundary=\"outer\"\n\n\
             --outer\nContent-Type: multipart/alternative; boundary=\"inner\"\n\n\
             --inner\nContent-Type: text/plain\n\n{KEY}\n--inner--\n--outer--\n"
        );
        let message = Message::parse(&raw);
        assert!(message.body.contains(BEGIN), "{}", message.body);
    }

    #[test]
    fn a_message_nested_past_the_limit_has_no_body() {
        let mut part = format!("Content-Type: text/plain\n\n{KEY}\n");
        for i in 0..20 {
            let boundary = format!("b{i}");
            part = format!(
                "Content-Type: multipart/mixed; boundary=\"{boundary}\"\n\n\
                 --{boundary}\n{part}\n--{boundary}--\n"
            );
        }
        let raw = format!("From: a@example.invalid\nSubject: x\n{part}");
        let message = Message::parse(&raw);
        assert!(
            !message.body.contains(BEGIN),
            "the depth limit stops the recursion: {}",
            message.body
        );
    }
}
