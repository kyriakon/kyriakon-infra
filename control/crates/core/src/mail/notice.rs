//! Notices: the one way anything leaves the box, and the record that stops a
//! second copy.
//!
//! A notice is recorded in the account's own `notices.jsonl` **before** it is
//! enqueued, deduplicated on the notice type and its subject. That ordering is
//! the spec's accepted direction: a crash between the record and the send loses
//! an email, which is visible in the file and on the account page, where a
//! duplicate would be a member reading the same message twice.
//!
//! Everything leaves through the local enqueuer (`/usr/sbin/sendmail` by
//! default), which the config names, so the tests point it at a stub and the
//! DKIM signing stays the smtpd's.

use std::process::Stdio;

use tokio::io::AsyncWriteExt;
use tokio::process::Command;

use super::Error;
use crate::config::DrainConfig;
use crate::store::{Notice, Store};
use crate::util;

/// The RFC 5322 message: the headers the enqueuer reads and a plain-text body.
///
/// From is written here because the enqueuer would otherwise supply one from the
/// account that ran the drain, which is root: a member's first mail from the
/// platform read "Charlie Root <root@mail.kyriakon.net>". The DKIM signer covers
/// whatever From is present (`h=subject:to:date:from` in the signature the smtpd
/// adds), so naming it here is signed like any other header.
///
/// Message-ID is ours for the notices we track: it is minted from 128 bits and
/// recorded on the notice line before the send, and a delivery-status report
/// must return it from the message it quotes. That is what keeps a forged report
/// from stopping an account's clock.
fn message(from: &str, to: &str, subject: &str, body: &str, id: &str) -> String {
    format!(
        "From: {from}\nTo: {to}\nSubject: {subject}\nMessage-ID: <{id}@{MESSAGE_ID_DOMAIN}>\nMIME-Version: 1.0\nContent-Type: text/plain; charset=utf-8\n\n{body}\n"
    )
}

/// The envelope sender every notice leaves with, so a delivery-status report
/// comes back to the plaintext Maildir the drain reads rather than to root's
/// mailbox. `openbsd/etc/smtpd.conf` routes this one address to that spool; the
/// From header stays [`DrainConfig::from`], which is what the member reads.
pub const BOUNCE_ADDRESS: &str = "bounce@kyriakon.net";

/// The domain the notice Message-ID carries. The parser accepts an id from this
/// domain only, and the notice line stores the local part it minted.
pub const MESSAGE_ID_DOMAIN: &str = "kyriakon.net";

/// The notice types that open, carry and close a grace clock. Defined once so a
/// send site and the bounce parser cannot disagree about which notices the
/// deletion path waits on.
pub const PREPAID_LAPSED: &str = "prepaid.lapsed";
pub const PREPAID_GRACE: &str = "prepaid.grace";
pub const PREPAID_FINAL: &str = "prepaid.final";
pub const ACCOUNT_SUSPENDED: &str = "account.suspended";
pub const ACCOUNT_SUSPENDED_FINAL: &str = "account.suspended.final";
pub const GROUP_LAPSED: &str = "group.lapsed";
pub const GROUP_GRACE: &str = "group.grace";
pub const GROUP_FINAL: &str = "group.final";

/// The ones the grace sweeps act on.
pub const LIFECYCLE: [&str; 8] = [
    PREPAID_LAPSED,
    PREPAID_GRACE,
    PREPAID_FINAL,
    ACCOUNT_SUSPENDED,
    ACCOUNT_SUSPENDED_FINAL,
    GROUP_LAPSED,
    GROUP_GRACE,
    GROUP_FINAL,
];

/// An upload key was added or removed from the account page. It is not a
/// lifecycle notice; the bounce parser never acts on it.
pub const UPLOAD_KEY_CHANGED: &str = "upload-key.changed";

/// Enqueue one message through the enqueuer the config names. The message gets a
/// fresh Message-ID; nothing records it, because this path is for a reply or an
/// operator alert rather than a notice a DSN can be matched against.
pub async fn enqueue(cfg: &DrainConfig, to: &str, subject: &str, body: &str) -> Result<(), Error> {
    let id = crate::store::status_token().await?;
    enqueue_raw(cfg, &message(&cfg.from, to, subject, body, &id)).await
}

/// Enqueue an already-built message. The plain path builds one through
/// [`message`]; the export's encrypted attachment needs the whole MIME body,
/// which is not a thing `message` can say.
async fn enqueue_raw(cfg: &DrainConfig, raw: &str) -> Result<(), Error> {
    let mut child = Command::new(&cfg.sendmail)
        .arg("-i")
        .arg("-f")
        .arg(BOUNCE_ADDRESS)
        .arg("-t")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|source| Error::StartEnqueuer {
            program: cfg.sendmail.clone(),
            source,
        })?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(raw.as_bytes())
            .await
            .map_err(|source| Error::WriteEnqueuer {
                program: cfg.sendmail.clone(),
                source,
            })?;
        stdin
            .shutdown()
            .await
            .map_err(|source| Error::CloseEnqueuer {
                program: cfg.sendmail.clone(),
                source,
            })?;
    }
    let status = child.wait().await.map_err(|source| Error::WaitEnqueuer {
        program: cfg.sendmail.clone(),
        source,
    })?;
    if !status.success() {
        return Err(Error::EnqueuerExited {
            program: cfg.sendmail.clone(),
            status,
        });
    }
    Ok(())
}

/// The shape every subject a human operator reads takes: the component, then the
/// event. Two stable words, so a crowded mailbox can be filtered on the
/// component and triaged from the event without opening anything, and so the
/// same thing is called the same thing in every mail about it. The shell half
/// builds the identical shape in `scripts/lib.sh`, and both halves use its
/// component words: control, mail, spamd, ssh, acme, backup, keyring, host.
pub fn operator_subject(component: &str, event: &str) -> String {
    format!("kyriakon: {component}: {event}")
}

/// The notice type the account page's test message is recorded under, and the
/// subject the day's one carries. The date in the subject makes each day's test
/// a new notice rather than a suppressed retry, and the handler reads the same
/// pair from the account's record to refuse a second request the same day.
pub const TEST_MAIL_NOTICE: &str = "test-mail";

pub fn test_mail_subject(day: &str) -> String {
    format!("Your kyriakon.net test message ({day})")
}

/// One operator alert, the only way this half sends one, so the shape cannot
/// drift per call site: the subject names the component and the event, and the
/// body says what ran, when, what it found and what to do about it. It goes to
/// the reviewer, which is the one address the service reaches its operator at.
///
/// An alert that cannot be sent is printed rather than swallowed. A box whose
/// mail path is broken is exactly when this matters, and cron mails what a job
/// prints: under a subject of cron's own, which hides the component, and still
/// better than the operator hearing nothing at all.
pub async fn alert(cfg: &DrainConfig, component: &str, event: &str, found: &str, todo: &str) {
    let subject = operator_subject(component, event);
    // The same RFC 3339 UTC the journal lines carry, so the time in the mail and
    // the time in the record it is about are one format.
    let body = format!(
        "what it found: {found}\n\nwhat to do: {todo}\n\n\
         run: kyriakon-control-drain, release {}, at {}\n",
        cfg.release,
        util::filed_at(),
    );
    if let Err(e) = enqueue(cfg, &cfg.reviewer, &subject, &body).await {
        eprintln!("{subject}\n\n{body}\nthis alert could not be mailed: {e}");
    }
}

/// Whether the account already records a notice of this type and subject. An
/// unreadable record is an error rather than "not sent": reading it as empty
/// would send the member a second copy.
pub async fn already_sent(
    store: &Store,
    username: &str,
    notice_type: &str,
    subject: &str,
) -> Result<bool, Error> {
    Ok(store
        .log(&format!("accounts/{username}/notices.jsonl"))
        .jsonl::<Notice>()
        .await?
        .iter()
        .any(|n| n.notice_type == notice_type && n.subject == subject))
}

/// Record a notice and then enqueue it, in that order. `false` means the
/// account already records it, in which case nothing was sent and nothing was
/// written.
pub async fn send_account_notice(
    cfg: &DrainConfig,
    store: &Store,
    username: &str,
    notice_type: &str,
    subject: &str,
    to: &str,
    body: &str,
) -> Result<bool, Error> {
    if already_sent(store, username, notice_type, subject).await? {
        return Ok(false);
    }
    let id = crate::store::status_token().await?;
    record_and_enqueue(cfg, store, username, notice_type, subject, to, body, &id).await?;
    Ok(true)
}

/// The retryable send every lifecycle notice uses. A failed enqueue takes its
/// notice line back, so the next pass sends the same mail instead of reading it
/// as already sent and letting the grace sweep erase the account unwarned.
pub async fn send_account_notice_retryable(
    cfg: &DrainConfig,
    store: &Store,
    username: &str,
    notice_type: &str,
    subject: &str,
    to: &str,
    body: &str,
) -> Result<bool, Error> {
    if already_sent(store, username, notice_type, subject).await? {
        return Ok(false);
    }
    let id = crate::store::status_token().await?;
    record_and_enqueue_retryable(cfg, store, username, notice_type, subject, to, body, &id).await?;
    Ok(true)
}

/// [`send_again`]'s retryable form: if the enqueue fails, the notice line is
/// taken back, so a console resend that could not leave does not read as sent.
pub async fn send_again_retryable(
    cfg: &DrainConfig,
    store: &Store,
    username: &str,
    notice_type: &str,
    subject: &str,
    to: &str,
    body: &str,
) -> Result<(), Error> {
    let id = crate::store::status_token().await?;
    record_and_enqueue_retryable(cfg, store, username, notice_type, subject, to, body, &id).await
}

/// Record a notice and enqueue it whether or not the account already records
/// one. The resend of a member's payment instructions is the case: they asked
/// for the same message again, so the second copy is the point, and the line in
/// `notices.jsonl` is still written before it leaves.
pub async fn send_again(
    cfg: &DrainConfig,
    store: &Store,
    username: &str,
    notice_type: &str,
    subject: &str,
    to: &str,
    body: &str,
) -> Result<(), Error> {
    let id = crate::store::status_token().await?;
    record_and_enqueue(cfg, store, username, notice_type, subject, to, body, &id).await
}

/// Record a notice and enqueue it with one file attached, already encrypted to
/// the member's public key. The export's mailed path is the case: the written
/// part leaves as an attachment the member opens with the key they hold, and
/// the plain body is the written answer. The line is recorded before the send,
/// as every other notice's is.
#[allow(clippy::too_many_arguments)]
pub async fn send_account_notice_attachment(
    cfg: &DrainConfig,
    store: &Store,
    username: &str,
    notice_type: &str,
    subject: &str,
    to: &str,
    body: &str,
    filename: &str,
    attachment: &[u8],
) -> Result<(), Error> {
    let id = crate::store::status_token().await?;
    record(store, username, notice_type, subject, to, &id).await?;
    enqueue_raw(
        cfg,
        &attachment_message(&cfg.from, to, subject, body, filename, attachment, &id),
    )
    .await
}

/// The RFC 5322 message for a plain body with one attachment. The attachment is
/// armored ciphertext, so 7bit is honest and no base64 layer is needed; the
/// armor's lines are sixty-four characters, well inside the 998 the standard
/// allows.
fn attachment_message(
    from: &str,
    to: &str,
    subject: &str,
    body: &str,
    filename: &str,
    attachment: &[u8],
    id: &str,
) -> String {
    format!(
        "From: {from}\nTo: {to}\nSubject: {subject}\nMessage-ID: <{id}@{MESSAGE_ID_DOMAIN}>\nMIME-Version: 1.0\n\
         Content-Type: multipart/mixed; boundary=\"kyriakon-export\"\n\n\
         --kyriakon-export\nContent-Type: text/plain; charset=utf-8\n\n{body}\n\
         --kyriakon-export\nContent-Type: application/pgp-encrypted; name=\"{filename}\"\n\
         Content-Disposition: attachment; filename=\"{filename}\"\n\
         Content-Transfer-Encoding: 7bit\n\n{attachment}\n--kyriakon-export--\n",
        attachment = String::from_utf8_lossy(attachment),
    )
}

/// Append one notice line. Every sender records before it enqueues, so a crash
/// between the two loses an email rather than sending a duplicate on a retry.
async fn record(
    store: &Store,
    username: &str,
    notice_type: &str,
    subject: &str,
    to: &str,
    id: &str,
) -> Result<String, Error> {
    let line = Notice {
        version: 1,
        at: crate::util::filed_at(),
        notice_type: notice_type.to_string(),
        subject: subject.to_string(),
        id: id.to_string(),
        to: to.to_string(),
        delivery: None,
    };
    let encoded = serde_json::to_string(&line).map_err(|source| Error::EncodeNotice { source })?;
    store
        .log(&format!("accounts/{username}/notices.jsonl"))
        .append_mode(encoded.as_bytes(), store.dir_owner("accounts"), 0o640)
        .await
        .map_err(Error::from)?;
    Ok(encoded)
}

#[allow(clippy::too_many_arguments)]
async fn record_and_enqueue(
    cfg: &DrainConfig,
    store: &Store,
    username: &str,
    notice_type: &str,
    subject: &str,
    to: &str,
    body: &str,
    id: &str,
) -> Result<(), Error> {
    record(store, username, notice_type, subject, to, id).await?;
    enqueue_raw(cfg, &message(&cfg.from, to, subject, body, id)).await
}

/// The approval's send: unlike the other notices, a failed enqueue must not
/// leave the line recorded, because the approval is retried after provisioning
/// and `already_sent` would then skip the mail forever. The line is taken back
/// before the error leaves, as the application's confirmation stamp is cleared.
#[allow(clippy::too_many_arguments)]
async fn record_and_enqueue_retryable(
    cfg: &DrainConfig,
    store: &Store,
    username: &str,
    notice_type: &str,
    subject: &str,
    to: &str,
    body: &str,
    id: &str,
) -> Result<(), Error> {
    let line = record(store, username, notice_type, subject, to, id).await?;
    if let Err(e) = enqueue_raw(cfg, &message(&cfg.from, to, subject, body, id)).await {
        unrecord(store, username, &line).await?;
        return Err(e);
    }
    Ok(())
}

/// Take back the notice line a failed enqueue left recorded. The record's own
/// lock is held across the read and the rewrite, so an append that lands
/// meanwhile is either seen or follows the rewrite rather than being dropped.
async fn unrecord(store: &Store, username: &str, line: &str) -> Result<(), Error> {
    let path = format!("accounts/{username}/notices.jsonl");
    let log = store.log(&path);
    let _lock = log.lock().await?;
    let mut lines = log.raw_lines().await?;
    let Some(index) = lines.iter().rposition(|written| written == line) else {
        return Ok(());
    };
    lines.remove(index);
    let mut bytes = lines.join("\n");
    if !bytes.is_empty() {
        bytes.push('\n');
    }
    store
        .rewrite_log_mode(&path, bytes.as_bytes(), store.dir_owner("accounts"), 0o640)
        .await
        .map_err(Error::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A stub enqueuer: it appends its own stdin to `sent` beside it and its
    /// arguments to `sent.args`, so a test reads exactly what would have
    /// reached the box's smtpd and under which envelope sender. The paths are
    /// written into the script rather than passed through the environment,
    /// because the tests share one process and an environment variable is a
    /// race between them.
    fn stub(dir: &std::path::Path) -> String {
        let path = dir.join("enqueuer.sh");
        let sent = dir.join("sent");
        std::fs::write(
            &path,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{sent}.args'\ncat >> '{sent}'\n",
                sent = sent.display()
            ),
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path.to_str().unwrap().to_string()
    }

    fn cfg(dir: &std::path::Path) -> DrainConfig {
        DrainConfig {
            store_root: dir.join("store").to_str().unwrap().to_string(),
            reserved: dir.join("reserved").to_str().unwrap().to_string(),
            scripts: dir.join("bin").to_str().unwrap().to_string(),
            sendmail: stub(dir),
            passwd: dir.join("passwd").to_str().unwrap().to_string(),
            mail_domains: dir.join("mail_domains").to_str().unwrap().to_string(),
            virtuals: dir.join("virtuals").to_str().unwrap().to_string(),
            mail_from: dir.join("mail_from").to_str().unwrap().to_string(),
            dkim_domains: dir.join("dkim_domains").to_str().unwrap().to_string(),
            spamd_alloweddomains: dir
                .join("spamd.alloweddomains")
                .to_str()
                .unwrap()
                .to_string(),
            approval_key: dir.join("key").to_str().unwrap().to_string(),
            keyring_dir: dir.join("keyring").to_str().unwrap().to_string(),
            stripe_webhook_secret: String::new(),
            stripe_api_key: String::new(),
            stripe_payment_link: String::new(),
            stripe_group_payment_link: String::new(),
            keyring_publish_token: String::new(),
            reviewer: "reviewer@example.invalid".to_string(),
            from: "kyriakon <hello@example.invalid>".to_string(),
            base_url: "https://signup.kyriakon.net".to_string(),
            price_gbp: "20.00".to_string(),
            group_price_gbp: "40.00".to_string(),
            postal_address: "REPLACE_ME".to_string(),
            mail_dir: dir.join("mail").to_str().unwrap().to_string(),
            bounce_dir: dir.join("bounce").to_str().unwrap().to_string(),
            release: "2026-10-10 abc1234".to_string(),
            mail_host: "mail.kyriakon.net".to_string(),
            ipv4: "192.0.2.10".to_string(),
            ipv6: "2001:db8::10".to_string(),
            dkim_selector: "mail".to_string(),
            dkim_public_key: "v=DKIM1; k=rsa; p=example".to_string(),
            dmarc_rua: "mailto:dmarc@kyriakon.net".to_string(),
            resolver: "/usr/bin/dig".to_string(),
            repquota: "/usr/sbin/repquota".to_string(),
            quota_mount: "/home".to_string(),
            rates: dir.join("rates/xmr-gbp.json").to_str().unwrap().to_string(),
            rate_endpoint: "https://rates.example.invalid/simple/price".to_string(),
            rates_fetch: "/usr/bin/true".to_string(),
            gpg: "/usr/bin/true".to_string(),
            keygen_check: crate::config::KEYGEN_CHECK.to_string(),
            proof_dir: dir.join("logins").to_str().unwrap().to_string(),
            public_root: "/home/www".to_string(),
            group_conf_dir: "/etc/httpd.d".to_string(),
        }
    }

    #[tokio::test]
    async fn every_notice_leaves_with_the_bounce_mailbox_as_its_envelope_sender() {
        let dir = std::env::temp_dir().join(format!("control-notice-env-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = cfg(&dir);
        enqueue(&cfg, "a@b.c", "Your application", "hello")
            .await
            .unwrap();
        // The From header is what the member reads; the envelope sender is
        // where smtpd sends the DSN, and it must be the routed mailbox or the
        // bounce record never sees the report.
        assert_eq!(
            std::fs::read_to_string(dir.join("sent.args"))
                .unwrap()
                .trim(),
            "-i -f bounce@kyriakon.net -t"
        );
        let sent = std::fs::read_to_string(dir.join("sent")).unwrap();
        assert!(
            sent.contains("From: kyriakon <hello@example.invalid>\n"),
            "{sent}"
        );
    }

    #[tokio::test]
    async fn a_notice_is_recorded_before_it_is_enqueued_and_only_once() {
        let dir = std::env::temp_dir().join(format!("control-notice-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = cfg(&dir);
        let store = Store::new(&cfg.store_root);
        store.ensure_dir("accounts/secretary").await.unwrap();

        assert!(send_account_notice(
            &cfg,
            &store,
            "secretary",
            "approval.decision",
            "Your application",
            "a@b.c",
            "hello"
        )
        .await
        .unwrap());
        // The record exists before the send is observable, and the message left.
        let sent = std::fs::read_to_string(dir.join("sent")).unwrap();
        assert!(sent.contains("To: a@b.c"), "{sent}");
        // The sender is the platform's, not the account that ran the drain.
        assert!(
            sent.contains("From: kyriakon <hello@example.invalid>\n"),
            "{sent}"
        );
        assert!(sent.contains("Subject: Your application"), "{sent}");
        // The Message-ID on the wire is the one the line records, so a DSN
        // quoting that message can be matched and a guessed one cannot.
        let recorded: Notice = serde_json::from_str(
            std::fs::read_to_string(dir.join("store/accounts/secretary/notices.jsonl"))
                .unwrap()
                .lines()
                .last()
                .expect("a notice line"),
        )
        .unwrap();
        assert_eq!(recorded.id.len(), 26, "128 bits in Crockford base32");
        assert!(
            sent.contains(&format!("Message-ID: <{}@kyriakon.net>", recorded.id)),
            "the recorded marker is not the one that left: {sent}"
        );
        // The handler renders the notice list from this file, so it is group
        // readable by the accounts directory's group rather than root-only.
        use std::os::unix::fs::MetadataExt;
        let record = std::fs::metadata(dir.join("store/accounts/secretary/notices.jsonl"))
            .expect("the notice record");
        assert_eq!(record.mode() & 0o777, 0o640, "the notice record is 0640");
        let accounts = std::fs::metadata(dir.join("store/accounts")).unwrap();
        assert_eq!(
            record.gid(),
            accounts.gid(),
            "and carries the accounts directory's group"
        );
        // The second attempt does nothing: no second message, no second line.
        assert!(!send_account_notice(
            &cfg,
            &store,
            "secretary",
            "approval.decision",
            "Your application",
            "a@b.c",
            "hello"
        )
        .await
        .unwrap());
        assert_eq!(
            store
                .log("accounts/secretary/notices.jsonl")
                .jsonl::<Notice>()
                .await
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            std::fs::read_to_string(dir.join("sent"))
                .unwrap()
                .matches("Subject:")
                .count(),
            1
        );

        std::fs::remove_dir_all(&dir).unwrap();
    }
}
