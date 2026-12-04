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
    let (cert, raw, packets) = public_packets(armor)?;
    if !cert.fingerprint.eq_ignore_ascii_case(fingerprint)
        || !packets.iter().any(|packet| packet.tag == 13)
    {
        return Ok(None);
    }
    certificate(gpg, &raw, &cert.fingerprint, address).await
}

pub fn refresh_export_fingerprint(armor: &str) -> Result<String, Error> {
    let armor = armor.trim();
    if !armor.starts_with(super::BEGIN) || !armor.ends_with(super::END) {
        return Err(Error::NotArmoured);
    }
    public_packets(armor).map(|(cert, _, _)| cert.fingerprint)
}

/// Retain only requested identities in durable refresh state. The original
/// upload and its digest are needed only while proving the signing challenge.
pub fn refresh_evidence(armor: &str, addresses: &[String]) -> Result<String, Error> {
    let (_, _, packets) = public_packets(armor)?;
    let mut bytes = Vec::new();
    let mut keep = false;
    for packet in &packets {
        if packet.tag != 2 {
            keep = matches!(packet.tag, 6 | 14)
                || packet.tag == 13
                    && std::str::from_utf8(&packet.body)
                        .is_ok_and(|uid| addresses.iter().any(|address| uid_matches(uid, address)));
        }
        if keep {
            append_packet(&mut bytes, packet);
        }
    }
    let mut result = format!("{}\n\n", super::BEGIN);
    let mut base64 = super::base64_encode(&bytes);
    while !base64.len().is_multiple_of(4) {
        base64.push('=');
    }
    for line in base64.as_bytes().chunks(64) {
        result.push_str(std::str::from_utf8(line).expect("base64 is ASCII"));
        result.push('\n');
    }
    // GnuPG 2.4 misreads some unpadded v4 blocks without the CRC. V6 omits it.
    if packets[0].body.first() == Some(&4) {
        let mut crc = 0x00B7_04CEu32;
        for byte in bytes {
            crc ^= u32::from(byte) << 16;
            for _ in 0..8 {
                crc <<= 1;
                if crc & 0x0100_0000 != 0 {
                    crc ^= 0x0186_4CFB;
                }
            }
        }
        result.push('=');
        result.push_str(&super::base64_encode(&crc.to_be_bytes()[1..]));
        result.push('\n');
    }
    result.push_str(super::END);
    result.push('\n');
    Ok(result)
}

fn public_packets(armor: &str) -> Result<(super::Cert, Vec<u8>, Vec<super::Packet>), Error> {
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
    if incoming.first().map(|packet| packet.tag) != Some(6) {
        return Err(Error::WkdInputMissingLeadingPrimary);
    }
    if let Some(packet) = incoming
        .iter()
        .find(|packet| !matches!(packet.tag, 2 | 6 | 13 | 14 | 17))
    {
        return Err(Error::WkdUnexpectedInputPacket { tag: packet.tag });
    }
    Ok((cert, raw, incoming))
}

async fn certificate(
    gpg: &str,
    raw: &[u8],
    fingerprint: &str,
    address: &str,
) -> Result<Option<(Vec<u8>, Option<u64>)>, Error> {
    if !filter_safe_address(address) {
        return Err(Error::WkdUnsupportedMailbox);
    }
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
        Some(raw),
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
            && fields.next() == Some(fingerprint)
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
    let Some(original_until) = valid_until(imported, fingerprint, None, Some(address), now_secs())?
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
            fingerprint,
        ],
        None,
    )
    .await?;
    let filtered = packets(&binary).ok_or(Error::PacketStructureUnreadable)?;
    if single_fingerprint(&filtered)? != fingerprint {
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
        fingerprint,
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

/// Add only the requested self-certified identities to the authoritative key.
/// Neither direct-key packets nor subkey bindings from the upload enter the answer.
pub async fn refresh_certificate(
    gpg: &str,
    authority: &str,
    export: &str,
    fingerprint: &str,
    address: &str,
) -> Result<Option<(Vec<u8>, Option<u64>)>, Error> {
    let (current, authoritative, authority_packets) = public_packets(authority)?;
    let (proposed, export, export_packets) = public_packets(export)?;
    if !current.fingerprint.eq_ignore_ascii_case(fingerprint)
        || proposed.fingerprint != current.fingerprint
    {
        return Ok(None);
    }
    let fingerprint = current.fingerprint.as_str();
    let subkeys = |packet: &super::Packet| packet.tag == 14;
    if !authority_packets
        .iter()
        .filter(|p| subkeys(p))
        .map(|p| &p.body)
        .eq(export_packets
            .iter()
            .filter(|p| subkeys(p))
            .map(|p| &p.body))
    {
        return Err(Error::WkdRefreshSubkeysChanged);
    }
    let Some((certified, _)) = certificate(gpg, &export, fingerprint, address).await? else {
        return Ok(None);
    };
    let matches = |packet: &super::Packet| {
        packet.tag == 13
            && std::str::from_utf8(&packet.body).is_ok_and(|uid| uid_matches(uid, address))
    };
    if authority_packets.iter().any(matches) {
        // An existing UID's self-signatures, including revocations, belong to delivery.
        return certificate(gpg, &authoritative, fingerprint, address).await;
    }
    let home = ScratchHome::new()?;
    let stop = Instant::now() + GPG_TIMEOUT;
    let authoritative_listing = key_listing(gpg, &home, stop, &authoritative).await?;
    let Some(authoritative_until) = valid_until(
        &authoritative_listing,
        fingerprint,
        None,
        Some(address),
        now_secs(),
    )?
    else {
        return Ok(None);
    };
    let certified = packets(&certified).ok_or(Error::PacketStructureUnreadable)?;
    let mut candidate = Vec::with_capacity(authoritative.len());
    let mut inserted = false;
    for packet in &authority_packets {
        if packet.tag == 14 && !inserted {
            append_uids(&mut candidate, &certified);
            inserted = true;
        }
        append_packet(&mut candidate, packet);
    }
    if !inserted {
        append_uids(&mut candidate, &certified);
    }
    let Some((answer, expires)) = certificate(gpg, &candidate, fingerprint, address).await? else {
        return Ok(None);
    };
    let answer_listing = key_listing(gpg, &home, stop, &answer).await?;
    if key_policy(&answer_listing) != key_policy(&authoritative_listing) {
        return Err(Error::WkdRefreshKeyPolicyChanged);
    }
    let until = authoritative_until.min(expires.unwrap_or(NEVER));
    Ok((until > now_secs()).then_some((answer, (until != NEVER).then_some(until))))
}

fn append_packet(out: &mut Vec<u8>, packet: &super::Packet) {
    out.extend([0xc0 | packet.tag, 255]);
    out.extend((packet.body.len() as u32).to_be_bytes());
    out.extend(&packet.body);
}

fn append_uids(out: &mut Vec<u8>, certified: &[super::Packet]) {
    let mut in_uid = false;
    for packet in certified {
        if packet.tag != 2 {
            in_uid = packet.tag == 13;
        }
        if in_uid {
            append_packet(out, packet);
        }
    }
}

async fn key_listing(
    gpg: &str,
    home: &ScratchHome,
    stop: Instant,
    certificate: &[u8],
) -> Result<String, Error> {
    let listing = run(
        gpg,
        home,
        stop,
        WkdGpgStage::InspectExport,
        &["--with-colons", "--with-sig-check", "--show-keys"],
        Some(certificate),
    )
    .await?;
    String::from_utf8(listing).map_err(|error| Error::WkdListingNotUtf8 {
        stage: WkdGpgStage::InspectExport,
        source: error.utf8_error(),
    })
}

fn key_policy(listing: &str) -> Vec<(&str, &str, &str, &str)> {
    listing
        .lines()
        .filter_map(|line| {
            let mut fields = line.split(':');
            let kind = fields.next()?;
            if !matches!(kind, "pub" | "sub") {
                return None;
            }
            let validity = fields.next()?;
            let key_id = fields.nth(2)?;
            let expires = fields.nth(1)?;
            let capabilities = fields.nth(3)?;
            Some((validity, key_id, expires, capabilities))
        })
        .collect()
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
