use super::{
    base_command, gpg_unrun, inspected_packets, now_secs, packets, run_bounded, single_fingerprint,
    timed_out, Error, ScratchHome, GPG_TIMEOUT,
};
use crate::wkd::MAX_KEY;
use tokio::time::Instant;

const NEVER: u64 = u64::MAX;
const BAD_LISTING: Error = Error::WkdCertificate("unexpected GnuPG certificate listing");

/// Verify the current delivery certificate and export only the approved mailbox's
/// identities. The binary answer may be served strictly before its UNIX deadline,
/// or without an expiration deadline when all necessary material is indefinite.
/// A known ineligible key is a miss; an unverifiable result is an error.
pub async fn wkd_certificate(
    gpg: &str,
    armor: &str,
    fingerprint: &str,
    address: &str,
) -> Result<Option<(Vec<u8>, Option<u64>)>, Error> {
    if !filter_safe_address(address) {
        return Err(Error::WkdCertificate(
            "address is not a supported ASCII mailbox",
        ));
    }
    if armor.len() > MAX_KEY {
        return Err(Error::WkdCertificate(
            "input exceeds the certificate size limit",
        ));
    }
    if kyriakon_mailparse::lines(armor.as_bytes())
        .any(|line| super::trim_bytes(line.text) == b"-----BEGIN PGP PRIVATE KEY BLOCK-----")
    {
        return Err(Error::WkdCertificate("input contains private key material"));
    }
    let (cert, incoming) = inspected_packets(armor)?;
    if !cert.fingerprint.eq_ignore_ascii_case(fingerprint) {
        return Ok(None);
    }
    if incoming.first().map(|packet| packet.tag) != Some(6)
        || incoming
            .iter()
            .any(|packet| !matches!(packet.tag, 2 | 6 | 13 | 14 | 17))
    {
        return Err(Error::WkdCertificate(
            "input is not a transferable public certificate",
        ));
    }
    if !incoming.iter().any(|packet| packet.tag == 13) {
        return Ok(None);
    }
    drop(incoming);
    let home = ScratchHome::new()?;
    let stop = Instant::now() + GPG_TIMEOUT;
    // A real import verifies self-signatures and bindings before any filtering.
    let imported = run(
        gpg,
        &home,
        stop,
        &[
            "--with-colons",
            "--with-sig-list",
            "--status-fd",
            "1",
            "--import-options",
            "import-show",
            "--import",
        ],
        Some(cert.material.as_bytes()),
    )
    .await?;
    let imported = std::str::from_utf8(&imported).map_err(|_| BAD_LISTING)?;
    if !imported.lines().any(|line| {
        let mut fields = line.split_ascii_whitespace();
        fields.next() == Some("[GNUPG:]")
            && fields.next() == Some("IMPORT_OK")
            && fields.next() == Some("1")
            && fields.next() == Some(cert.fingerprint.as_str())
    }) {
        // IMPORT_RES count, no_user_id, imported. No self-certified UID survived import.
        if imported
            .lines()
            .any(|line| line.starts_with("[GNUPG:] IMPORT_RES 1 1 0 "))
        {
            return Ok(None);
        }
        return Err(Error::WkdCertificate(
            "GnuPG did not import the expected certificate",
        ));
    }
    let Some(original_until) = valid_until(imported, &cert.fingerprint, None, now_secs())? else {
        return Ok(None);
    };

    let filter = format!("keep-uid=mbox = {address} && revoked = 0 && expired = 0");
    let binary = run(
        gpg,
        &home,
        stop,
        &[
            "--export-options",
            "export-minimal,no-export-attributes",
            "--export-filter",
            &filter,
            "--export",
            &cert.fingerprint,
        ],
        None,
    )
    .await?;
    let filtered = packets(&binary).ok_or(Error::PacketStructureUnreadable)?;
    if single_fingerprint(&filtered)? != cert.fingerprint {
        return Err(Error::WkdCertificate(
            "export changed the primary fingerprint",
        ));
    }
    let mut uid_count = 0;
    for packet in filtered {
        match packet.tag {
            2 | 6 | 14 => (),
            13 if uid_matches(&packet.body, address) => uid_count += 1,
            _ => {
                return Err(Error::WkdCertificate(
                    "export contains an unexpected identity or packet",
                ))
            }
        }
    }
    if uid_count == 0 {
        return Ok(None);
    }

    // Removing identities can change the primary's effective validity or capabilities.
    let listed = run(
        gpg,
        &home,
        stop,
        &["--with-colons", "--with-sig-check", "--show-keys"],
        Some(&binary),
    )
    .await?;
    let listed = std::str::from_utf8(&listed).map_err(|_| BAD_LISTING)?;
    let Some(filtered_until) = valid_until(listed, &cert.fingerprint, Some(uid_count), now_secs())?
    else {
        return Ok(None);
    };
    let until = original_until.min(filtered_until);
    Ok((until > now_secs()).then_some((binary, (until != NEVER).then_some(until))))
}

async fn run(
    gpg: &str,
    home: &ScratchHome,
    stop: Instant,
    args: &[&str],
    input: Option<&[u8]>,
) -> Result<Vec<u8>, Error> {
    let timeout = stop.saturating_duration_since(Instant::now());
    if timeout.is_zero() {
        return Err(timed_out(gpg));
    }
    let mut command = base_command(gpg, home.path());
    command.arg("--no-auto-key-retrieve").args(args);
    // stderr can contain submitted identities, so never collect it.
    let ran = run_bounded(command, input, timeout, Some(MAX_KEY), false)
        .await
        .map_err(|error| gpg_unrun(error, gpg))?;
    if !ran.status.success() {
        return Err(Error::WkdCertificate(
            "GnuPG rejected the certificate or could not process it",
        ));
    }
    ran.written.map_err(|source| Error::WriteGpg { source })?;
    Ok(ran.stdout)
}

// The literal inserted in GnuPG's filter accepts no operators or whitespace.
fn filter_safe_address(address: &str) -> bool {
    let Some((local, domain)) = address.split_once('@') else {
        return false;
    };
    address.len() <= 254
        && !local.is_empty()
        && !domain.is_empty()
        && local
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+'))
        && domain
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
}

fn uid_matches(raw: &[u8], address: &str) -> bool {
    let Ok(uid) = std::str::from_utf8(raw) else {
        return false;
    };
    if uid.chars().any(char::is_control) {
        return false;
    }
    if uid.eq_ignore_ascii_case(address) {
        return true;
    }
    if uid
        .trim_ascii_end()
        .split_once('<')
        .and_then(|(name, rest)| rest.strip_suffix('>').map(|mailbox| (name, mailbox)))
        .is_some_and(|(name, mailbox)| {
            !name.contains(['>', '@']) && mailbox.eq_ignore_ascii_case(address)
        })
    {
        return true;
    }
    // Accept a single RFC 5322 mailbox with comments after the angle address.
    kyriakon_mailparse::parse_address_list(raw).is_ok_and(|mailboxes| {
        matches!(mailboxes.as_slice(), [mailbox] if mailbox.address.eq_ignore_ascii_case(address))
    })
}

fn time(field: &str) -> Result<u64, Error> {
    field.parse().map_err(|_| BAD_LISTING)
}

fn expiration(field: &str) -> Result<u64, Error> {
    match field {
        "" | "0" => Ok(NEVER),
        date => time(date),
    }
}

fn current(validity: &str, created: &str, until: u64, now: u64) -> Result<bool, Error> {
    match validity {
        "i" | "d" | "r" | "e" | "n" => Ok(false),
        "o" | "-" | "q" | "m" | "f" | "u" | "w" | "s" => Ok(time(created)? <= now && until > now),
        _ => Err(BAD_LISTING),
    }
}

/// GnuPG's colon fields report key and UID expiry. A direct-key or subkey binding
/// signature can also expire before the key itself.
fn valid_until(
    listing: &str,
    fingerprint: &str,
    expected_uids: Option<usize>,
    now: u64,
) -> Result<Option<u64>, Error> {
    let mut primary = None;
    let mut reported_fingerprint = false;
    let mut eligible = false;
    let mut in_subkey = false;
    let mut uids = 0;
    let mut deadline = NEVER;
    let mut longest_encryption = 0;
    let mut pending_encryption = 0;
    for line in listing.lines() {
        let mut fields = line.split(':');
        let kind = fields.next().unwrap_or_default();
        if kind == "fpr" && !in_subkey {
            if primary.is_none() || reported_fingerprint || fields.nth(8) != Some(fingerprint) {
                return Err(BAD_LISTING);
            }
            reported_fingerprint = true;
            continue;
        }
        match kind {
            "sec" | "ssb" => return Err(BAD_LISTING),
            "pub" | "uid" | "uat" | "sub" => {
                longest_encryption = longest_encryption.max(pending_encryption);
                pending_encryption = 0;
            }
            "sig" => (),
            _ => continue,
        }
        let [Some(validity), _, _, Some(keyid), Some(created), Some(expires), .., Some(class), Some(caps)] =
            std::array::from_fn::<_, 11, _>(|_| fields.next())
        else {
            return Err(BAD_LISTING);
        };
        let until = expiration(expires)?;
        match kind {
            "pub" => {
                if primary.replace(keyid).is_some() || keyid.is_empty() {
                    return Err(BAD_LISTING);
                }
                eligible = current(validity, created, until, now)?
                    && caps.contains('E')
                    && !caps.contains('D');
                deadline = until;
                if eligible && caps.contains('e') {
                    pending_encryption = until;
                }
            }
            "uid" | "uat" => {
                let active = current(validity, created, until, now)?;
                if kind == "uid" {
                    uids += 1;
                } else if expected_uids.is_some() {
                    return Err(BAD_LISTING);
                }
                if active {
                    // The original key's other certifications may determine its primary validity.
                    deadline = deadline.min(until);
                } else if expected_uids.is_some() {
                    eligible = false;
                }
            }
            "sub" => {
                in_subkey = true;
                if caps.contains('e') && current(validity, created, until, now)? {
                    pending_encryption = until;
                }
            }
            "sig" if primary == Some(keyid) && until > now && until != NEVER => {
                // Import already checked the bindings; its pre-store signature listing can mark
                // the issuer unknown. The filtered listing can check against the imported primary.
                if expected_uids.is_some() && validity != "!" {
                    continue;
                }
                if class.starts_with("1f") {
                    deadline = deadline.min(until);
                } else if class.starts_with("18") {
                    pending_encryption = pending_encryption.min(until);
                }
            }
            _ => (),
        }
    }
    if !reported_fingerprint || expected_uids.is_some_and(|count| count != uids) {
        return Err(BAD_LISTING);
    }
    let until = deadline.min(longest_encryption.max(pending_encryption));
    Ok((eligible && uids != 0 && until > now).then_some(until))
}

#[cfg(test)]
mod tests;
