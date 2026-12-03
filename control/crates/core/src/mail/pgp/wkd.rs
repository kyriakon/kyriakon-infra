use super::{
    base_command, gpg_unrun, inspected_packets, now_secs, packets, run_bounded, single_fingerprint,
    timed_out, Error, ScratchHome, WkdGpgStage, GPG_TIMEOUT,
};
use crate::wkd::MAX_KEY;
use tokio::time::Instant;

const NEVER: u64 = u64::MAX;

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
        return Err(Error::WkdUnsupportedMailbox);
    }
    if armor.len() > MAX_KEY {
        return Err(Error::WkdCertificateTooLarge {
            size: armor.len(),
            limit: MAX_KEY,
        });
    }
    if kyriakon_mailparse::lines(armor.as_bytes())
        .any(|line| super::trim_bytes(line.text) == b"-----BEGIN PGP PRIVATE KEY BLOCK-----")
    {
        return Err(Error::WkdPrivateKeyArmor);
    }
    let (cert, raw, incoming) = inspected_packets(armor)?;
    if !cert.fingerprint.eq_ignore_ascii_case(fingerprint) {
        return Ok(None);
    }
    if incoming.first().map(|packet| packet.tag) != Some(6) {
        return Err(Error::WkdInputMissingLeadingPrimary);
    }
    if let Some(packet) = incoming
        .iter()
        .find(|packet| !matches!(packet.tag, 2 | 6 | 13 | 14 | 17))
    {
        return Err(Error::WkdUnexpectedInputPacket { tag: packet.tag });
    }
    if !incoming.iter().any(|packet| packet.tag == 13) {
        return Ok(None);
    }
    drop(incoming);
    let home = ScratchHome::new()?;
    let stop = Instant::now() + GPG_TIMEOUT;
    // A real import verifies self-signatures and bindings before any filtering.
    // Import the checked bytes so optional armor checksums do not affect GnuPG.
    let imported = run(
        gpg,
        &home,
        stop,
        WkdGpgStage::Import,
        &[
            "--with-colons",
            "--with-sig-list",
            "--status-fd",
            "1",
            "--import-options",
            "import-show",
            "--import",
        ],
        Some(&raw),
    )
    .await?;
    let imported = std::str::from_utf8(&imported).map_err(|source| Error::WkdListingNotUtf8 {
        stage: WkdGpgStage::Import,
        source,
    })?;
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
        return Err(Error::WkdExpectedCertificateNotImported);
    }
    let Some(original_until) =
        valid_until(imported, &cert.fingerprint, None, Some(address), now_secs())?
    else {
        return Ok(None);
    };

    let filter = format!("keep-uid=mbox = {address} && revoked = 0 && expired = 0");
    let binary = run(
        gpg,
        &home,
        stop,
        WkdGpgStage::Export,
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
        return Err(Error::WkdExportFingerprintChanged);
    }
    let mut uid_count = 0;
    for packet in filtered {
        match packet.tag {
            2 | 6 | 14 => (),
            13 => {
                let uid = std::str::from_utf8(&packet.body)
                    .map_err(|source| Error::WkdExportUidNotUtf8 { source })?;
                if !uid_matches(uid, address) {
                    return Err(Error::WkdUnexpectedExportUid);
                }
                uid_count += 1;
            }
            tag => return Err(Error::WkdUnexpectedExportPacket { tag }),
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
        WkdGpgStage::InspectExport,
        &["--with-colons", "--with-sig-check", "--show-keys"],
        Some(&binary),
    )
    .await?;
    let listed = std::str::from_utf8(&listed).map_err(|source| Error::WkdListingNotUtf8 {
        stage: WkdGpgStage::InspectExport,
        source,
    })?;
    let Some(filtered_until) = valid_until(
        listed,
        &cert.fingerprint,
        Some(uid_count),
        Some(address),
        now_secs(),
    )?
    else {
        return Ok(None);
    };
    let until = original_until.min(filtered_until);
    Ok((until > now_secs()).then_some((binary, (until != NEVER).then_some(until))))
}

/// Verify a same-fingerprint refresh export against the authoritative delivery
/// key before it may add identities to WKD. The export may add User IDs, but its
/// encryption subkeys must be the ones delivery already uses: otherwise the
/// published answer would invite mail to material the box never installed.
pub async fn refresh_certificate(
    gpg: &str,
    authority: &str,
    export: &str,
    fingerprint: &str,
    address: &str,
) -> Result<Option<(Vec<u8>, Option<u64>)>, Error> {
    let (_, _, authority_packets) = inspected_packets(authority)?;
    let (cert, _, export_packets) = inspected_packets(export)?;
    if !cert.fingerprint.eq_ignore_ascii_case(fingerprint) {
        return Ok(None);
    }
    let subkeys = |packets: &[super::Packet]| {
        packets
            .iter()
            .filter(|packet| packet.tag == 14)
            .map(|packet| packet.body.clone())
            .collect::<Vec<_>>()
    };
    if subkeys(&authority_packets) != subkeys(&export_packets) {
        return Err(Error::WkdRefreshSubkeysChanged);
    }
    wkd_certificate(gpg, export, fingerprint, address).await
}

async fn run(
    gpg: &str,
    home: &ScratchHome,
    stop: Instant,
    stage: WkdGpgStage,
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
        return Err(Error::WkdGpgExited {
            stage,
            status: ran.status,
        });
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

fn uid_matches(uid: &str, address: &str) -> bool {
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
    kyriakon_mailparse::parse_address_list(uid.as_bytes()).is_ok_and(|mailboxes| {
        matches!(mailboxes.as_slice(), [mailbox] if mailbox.address.eq_ignore_ascii_case(address))
    })
}

fn expiration(field: &str, line: usize) -> Result<u64, Error> {
    match field {
        "" | "0" => Ok(NEVER),
        date => date
            .parse()
            .map_err(|source| Error::WkdListingInvalidExpiration { line, source }),
    }
}

fn current(
    validity: &str,
    created: &str,
    until: u64,
    now: u64,
    line: usize,
) -> Result<bool, Error> {
    match validity {
        "i" | "d" | "r" | "e" | "n" => Ok(false),
        "o" | "-" | "q" | "m" | "f" | "u" | "w" | "s" => {
            let created = created
                .parse::<u64>()
                .map_err(|source| Error::WkdListingInvalidCreation { line, source })?;
            Ok(created <= now && until > now)
        }
        _ => Err(Error::WkdListingUnknownValidity { line }),
    }
}

/// GnuPG's colon fields report key and UID expiry. A direct-key or subkey binding
/// signature can also expire before the key itself.
fn valid_until(
    listing: &str,
    fingerprint: &str,
    expected_uids: Option<usize>,
    address: Option<&str>,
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
    for (index, record) in listing.lines().enumerate() {
        let line = index + 1;
        let mut fields = record.split(':');
        let kind = fields.next().unwrap_or_default();
        if kind == "fpr" && !in_subkey {
            if primary.is_none() {
                return Err(Error::WkdListingMisplacedFingerprint { line });
            }
            if reported_fingerprint {
                return Err(Error::WkdListingDuplicateFingerprint { line });
            }
            let reported = fields
                .nth(8)
                .ok_or(Error::WkdListingTruncatedRecord { line })?;
            if reported != fingerprint {
                return Err(Error::WkdListingFingerprintMismatch { line });
            }
            reported_fingerprint = true;
            continue;
        }
        match kind {
            "sec" | "ssb" => return Err(Error::WkdListingSecretKey { line }),
            "pub" | "uid" | "uat" | "sub" => {
                longest_encryption = longest_encryption.max(pending_encryption);
                pending_encryption = 0;
            }
            "sig" => (),
            _ => continue,
        }
        let uid = fields.clone().nth(9).unwrap_or_default();
        let [Some(validity), _, _, Some(keyid), Some(created), Some(expires), .., Some(class), Some(caps)] =
            std::array::from_fn::<_, 11, _>(|_| fields.next())
        else {
            return Err(Error::WkdListingTruncatedRecord { line });
        };
        let until = expiration(expires, line)?;
        match kind {
            "pub" => {
                if primary.replace(keyid).is_some() {
                    return Err(Error::WkdListingDuplicatePrimary { line });
                }
                if keyid.is_empty() {
                    return Err(Error::WkdListingMissingPrimaryKeyId { line });
                }
                eligible = current(validity, created, until, now, line)?
                    && caps.contains('E')
                    && !caps.contains('D');
                deadline = until;
                if eligible && caps.contains('e') {
                    pending_encryption = until;
                }
            }
            "uid" | "uat" => {
                let active = current(validity, created, until, now, line)?;
                if kind == "uid" {
                    uids += 1;
                } else if expected_uids.is_some() {
                    return Err(Error::WkdListingExportedAttribute { line });
                }
                // Another identity's expiry must not withhold the requested one:
                // only the mailbox being answered may cap the deadline.
                let answered =
                    address.is_none_or(|address| kind != "uid" || uid_matches(uid, address));
                if active {
                    if answered {
                        deadline = deadline.min(until);
                    }
                } else if expected_uids.is_some() {
                    eligible = false;
                }
            }
            "sub" => {
                in_subkey = true;
                if caps.contains('e') && current(validity, created, until, now, line)? {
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
    if !reported_fingerprint {
        return Err(Error::WkdListingMissingFingerprint);
    }
    if let Some(expected) = expected_uids {
        if expected != uids {
            return Err(Error::WkdListingUidCountMismatch {
                expected,
                found: uids,
            });
        }
    }
    let until = deadline.min(longest_encryption.max(pending_encryption));
    Ok((eligible && uids != 0 && until > now).then_some(until))
}

#[cfg(test)]
mod tests;
