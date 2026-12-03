//! On-disk contract between the drain and the WKD responder. The responder can
//! compare a delivery input's identity without opening it or parsing OpenPGP.

use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha1::Sha1;
use sha2::Digest;

pub const DOMAIN: &str = "kyriakon.net";
pub const NAMESPACE: &str = "/.well-known/openpgpkey";
pub const MAX_KEY: usize = 1 << 20;
const MAX_RECORD: u64 = 4096;
const ALPHABET: &[u8; 32] = b"ybndrfg8ejkmcpqxot1uwisza345h769";

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sources {
    pub virtuals: PathBuf,
    pub keyring_dir: PathBuf,
}

impl Sources {
    pub fn key(&self, account: &str) -> PathBuf {
        self.keyring_dir.join(format!("{account}.asc"))
    }
}

pub fn directory(public_root: &Path, domain: &str) -> PathBuf {
    public_root.join("wkd").join(domain)
}

/// The grammar `scripts/provision-group-web.sh` gives a hosted domain: at least
/// two labels of lowercase letters, digits and hyphens.
pub fn valid_domain(value: &str) -> bool {
    let labels: Vec<&str> = value.split('.').collect();
    labels.len() >= 2
        && value.len() <= 253
        && labels.iter().all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        })
}

pub fn enabled(directory: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(directory.join("enabled")) {
        Ok(meta) if meta.is_file() => Ok(true),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid WKD enable file",
        )),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

pub fn valid_hash(value: &str) -> bool {
    value.len() == 32 && value.bytes().all(|b| ALPHABET.contains(&b))
}

/// SHA-1 is the WKD routing hash, never a signature or an authority check.
pub fn hash(localpart: &str) -> String {
    let mut sha = Sha1::new();
    for b in localpart.bytes() {
        sha.update([b.to_ascii_lowercase()]);
    }
    let digest = sha.finalize();
    let mut encoded = String::with_capacity(32);
    for chunk in digest.as_slice().as_chunks::<5>().0 {
        let bits = u64::from_be_bytes([0, 0, 0, chunk[0], chunk[1], chunk[2], chunk[3], chunk[4]]);
        for shift in (0..40).step_by(5).rev() {
            encoded.push(ALPHABET[((bits >> shift) & 31) as usize] as char);
        }
    }
    encoded
}

pub fn generation_id() -> String {
    ulid::Ulid::new().to_string()
}

pub fn valid_generation(value: &str) -> bool {
    ulid::Ulid::from_string(value).is_ok_and(|id| id.to_string() == value)
}

/// Witness to the applied file, including in-place edits and atomic replacement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stamp {
    device: u64,
    inode: u64,
    bytes: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}

impl Stamp {
    pub fn of(path: &Path) -> io::Result<Self> {
        Self::from_metadata(&fs::symlink_metadata(path)?)
    }

    pub fn from_metadata(meta: &Metadata) -> io::Result<Self> {
        if !meta.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "not a regular file",
            ));
        }
        Ok(Self {
            device: meta.dev(),
            inode: meta.ino(),
            bytes: meta.len(),
            modified: (meta.mtime(), meta.mtime_nsec()),
            changed: (meta.ctime(), meta.ctime_nsec()),
        })
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Active {
    pub generation: String,
    pub virtuals: Stamp,
    pub checked_until: u64,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub account: String,
    pub instance: String,
    pub source: Stamp,
    pub expires_at: Option<u64>,
    /// The accepted refresh batch an extra identity came from, when it did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh: Option<String>,
}

/// One signed WKD identity refresh, as the handler files it and the drain
/// checks it. The payload is the exact text the member signs; every field that
/// authorizes the batch is in it, so a changed address set, export or key is a
/// different signature.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RefreshChallenge {
    pub version: u32,
    pub request: String,
    pub account: String,
    pub instance: String,
    pub primary: String,
    pub addresses: Vec<String>,
    pub digest: String,
    pub expires: u64,
    pub export: String,
    pub payload: String,
}

pub const REFRESH_VERSION: u32 = 1;
pub const REFRESH_LIFETIME: u64 = 3600;

/// The verified refresh batch kept beside the account record. Root-only: it
/// carries the accepted public export, which is never published wholesale.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RefreshState {
    pub version: u32,
    pub request: String,
    pub primary: String,
    pub instance: String,
    pub addresses: Vec<String>,
    pub digest: String,
    pub export: String,
    pub accepted_at: String,
}

/// The hex SHA-256 of the exact accepted public-export bytes.
pub fn refresh_digest(bytes: &[u8]) -> String {
    let digest = sha2::Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// The text a member signs. `addresses` must already be canonical: sorted and
/// deduplicated by the caller, so the handler and the drain can rebuild it.
pub fn refresh_payload(
    request: &str,
    account: &str,
    instance: &str,
    primary: &str,
    addresses: &[String],
    digest: &str,
    expires: u64,
) -> String {
    format!(
        "kyriakon-wkd-refresh:{REFRESH_VERSION}\nrequest:{request}\naccount:{account}\ninstance:{instance}\nprimary:{primary}\naddresses:{}\ndigest:{digest}\nexpires:{expires}\n",
        addresses.join(",")
    )
}

pub fn open_regular(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "not a regular file",
        ));
    }
    Ok(file)
}

pub fn read_json<T: DeserializeOwned>(path: &Path) -> io::Result<T> {
    let file = open_regular(path)?;
    if file.metadata()?.len() > MAX_RECORD {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "oversize WKD record",
        ));
    }
    serde_json::from_reader(file.take(MAX_RECORD + 1)).map_err(io::Error::other)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refresh_payload_covers_every_bound_fact() {
        let addresses = vec!["a@example.org".to_string(), "b@example.org".to_string()];
        let digest = refresh_digest(b"export");
        let payload = refresh_payload(
            "01ARZ3NDEKTSV4RRFFQ69G5FAV",
            "alice",
            "2026-01-01T00:00:00Z",
            "ABC",
            &addresses,
            &digest,
            100,
        );
        assert_eq!(
            payload,
            format!(
                "kyriakon-wkd-refresh:1\nrequest:01ARZ3NDEKTSV4RRFFQ69G5FAV\naccount:alice\ninstance:2026-01-01T00:00:00Z\nprimary:ABC\naddresses:a@example.org,b@example.org\ndigest:{digest}\nexpires:100\n"
            )
        );
        assert_ne!(
            payload,
            refresh_payload(
                "01ARZ3NDEKTSV4RRFFQ69G5FAV",
                "alice",
                "2026-01-01T00:00:00Z",
                "ABC",
                &addresses,
                &refresh_digest(b"other"),
                100,
            )
        );
        assert_eq!(
            refresh_digest(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn wkd_hash_preserves_punctuation_and_folds_ascii_case() {
        assert_eq!(hash("Joe.Doe"), "iy9q119eutrkn8s1mk4r39qejnbu3n5q");
        assert_eq!(hash("Test"), "iffe93qcsgp4c8ncbb378rxjo6cn9q6u");
        assert_ne!(hash("joe_doe"), hash("joe.doe"));
        assert_ne!(hash("joe+tag"), hash("joe"));
    }
}
