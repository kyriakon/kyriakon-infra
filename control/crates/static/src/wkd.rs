use std::fmt;
use std::fs::{self, File};
use std::io;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use kyriakon_control_core::fastcgi::{Answer, Http, Reply, Request};
use kyriakon_control_core::flow::validate::username_shape;
use kyriakon_control_core::util;
use kyriakon_control_core::wkd::{self, Active, Entry, Sources, Stamp, MAX_KEY, NAMESPACE};

pub(super) fn reserved(path: &str) -> bool {
    path.strip_prefix(NAMESPACE)
        .is_some_and(|suffix| suffix.is_empty() || suffix.starts_with('/'))
}

/// The file a failed read was for. The paths carry a routing hash, so neither
/// this nor `Display` writes one: the step names the invariant that broke.
#[derive(Clone, Copy, Debug)]
enum Step {
    Marker,
    Active,
    ActiveStamp,
    Generation,
    Entry,
    Key,
    KeyStamp,
    TableStamp,
    Clock,
}

impl fmt::Display for Step {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Marker => "read the enable marker",
            Self::Active => "read the active pointer",
            Self::ActiveStamp => "witness the active pointer",
            Self::Generation => "stat the generation directory",
            Self::Entry => "read the entry",
            Self::Key => "read the published key",
            Self::KeyStamp => "witness the delivery key",
            Self::TableStamp => "witness the route table",
            Self::Clock => "read the clock",
        })
    }
}

/// Why an enabled view could not be verified. Every state is a 503: a miss is
/// an `Ok(404)`, and the two must not collapse.
#[derive(Debug)]
enum Failure {
    Io { step: Step, source: io::Error },
    LeaseExpired { checked_until: u64, now: u64 },
    BadGeneration,
    GenerationMissing,
    FaultPublished,
    BadEntry,
    KeyChanged,
    TableChanged,
    MarkerChanged,
    ActiveChanged,
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { step, source } => write!(f, "cannot {step}: {source}"),
            Self::LeaseExpired { checked_until, now } => {
                write!(f, "the view's lease ended at {checked_until}, now {now}")
            }
            Self::BadGeneration => f.write_str("the active pointer names no generation"),
            Self::GenerationMissing => f.write_str("the active generation is gone"),
            Self::FaultPublished => f.write_str("the address has a recorded publication fault"),
            Self::BadEntry => f.write_str("the entry names no valid mailbox instance"),
            Self::KeyChanged => f.write_str("the delivery key changed since publication"),
            Self::TableChanged => f.write_str("the route table changed since publication"),
            Self::MarkerChanged => f.write_str("the enable marker changed during the lookup"),
            Self::ActiveChanged => f.write_str("the active pointer changed during the lookup"),
        }
    }
}

impl std::error::Error for Failure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

fn at<T>(step: Step, result: io::Result<T>) -> Result<T, Failure> {
    result.map_err(|source| Failure::Io { step, source })
}

/// The directory a host's answers live in. A hosted domain names its own tree;
/// the platform domain, and any spelling that could not be one, the platform's.
pub(super) fn domain(host: &str) -> &str {
    if host != wkd::DOMAIN && wkd::valid_domain(host) {
        host
    } else {
        wkd::DOMAIN
    }
}

pub(super) fn answer(
    root: &Path,
    domain: &str,
    sources: Option<&Sources>,
    path: &str,
    request: &Request,
) -> Answer {
    let method = request.value("REQUEST_METHOD");
    let (status, key) = if !matches!(method, "GET" | "HEAD") {
        (405, None)
    } else if request.body_too_large {
        (413, None)
    } else {
        match (sources, path.strip_prefix(NAMESPACE)) {
            (Some(sources), Some("/policy")) => serve(root, domain, sources, None),
            (Some(sources), Some(suffix)) => suffix
                .strip_prefix("/hu/")
                .filter(|hash| wkd::valid_hash(hash))
                .map_or((404, None), |hash| serve(root, domain, sources, Some(hash))),
            _ => (404, None),
        }
    };
    let mut http = Http::file(status, "application/octet-stream", Vec::new())
        .with_header("Cache-Control", "no-store".into());
    if status == 405 {
        http = http.with_header("Allow", "GET, HEAD".into());
    }
    let len = key.as_ref().map_or(0, |(_, len)| *len);
    let reply = Reply::Http(http.with_header("Content-Length", len.to_string()));
    match key {
        Some((file, len)) if method == "GET" => Answer::File {
            head: reply.head_block(),
            file: tokio::fs::File::from_std(file),
            len,
            code: status,
        },
        _ => Answer::Reply(reply),
    }
}

fn serve(
    root: &Path,
    domain: &str,
    sources: &Sources,
    hash: Option<&str>,
) -> (u16, Option<(File, u64)>) {
    match lookup(root, domain, sources, hash) {
        Ok(answer) => answer,
        Err(failure) => {
            util::log(&format!("kyriakon-control-static: WKD {failure}"));
            (503, None)
        }
    }
}

fn lookup(
    root: &Path,
    domain: &str,
    sources: &Sources,
    hash: Option<&str>,
) -> Result<(u16, Option<(File, u64)>), Failure> {
    let directory = wkd::directory(root, domain);
    let release = (domain != wkd::DOMAIN).then(|| wkd::directory(root, wkd::DOMAIN));
    let serving = || -> Result<bool, Failure> {
        if let Some(dir) = &release {
            if !at(Step::Marker, wkd::enabled(dir))? {
                return Ok(false);
            }
        }
        Ok(at(Step::Marker, wkd::enabled(&directory))?
            && !at(Step::Marker, wkd::disabled(&directory))?)
    };
    if !serving()? {
        return Ok((404, None));
    }
    let active_path = directory.join("active");
    let active_stamp = at(Step::ActiveStamp, Stamp::of(&active_path))?;
    let active: Active = at(Step::Active, wkd::read_json(&active_path))?;
    let started_at = now()?;
    if started_at >= active.checked_until {
        return Err(Failure::LeaseExpired {
            checked_until: active.checked_until,
            now: started_at,
        });
    }
    if !wkd::valid_generation(&active.generation) {
        return Err(Failure::BadGeneration);
    }
    let generation = directory.join(&active.generation);
    if !at(Step::Generation, fs::symlink_metadata(&generation))?.is_dir() {
        return Err(Failure::GenerationMissing);
    }
    let mut expires_at = None;
    let mut key = None;
    if let Some(hash) = hash {
        if at(
            Step::Entry,
            present(&generation.join(format!("{hash}.fault"))),
        )? {
            return Err(Failure::FaultPublished);
        }
        let record = generation.join(format!("{hash}.json"));
        let payload = generation.join(format!("{hash}.pgp"));
        match wkd::read_json::<Entry>(&record) {
            Ok(entry) => {
                if username_shape(&entry.account).is_some() || entry.instance.is_empty() {
                    return Err(Failure::BadEntry);
                }
                expires_at = entry.expires_at;
                if expires_at.is_none_or(|expires| started_at < expires) {
                    let file = at(Step::Key, wkd::open_regular(&payload))?;
                    let len = at(Step::Key, file.metadata())?.len();
                    if len == 0
                        || len > MAX_KEY as u64
                        || at(Step::KeyStamp, Stamp::of(&sources.key(&entry.account)))?
                            != entry.source
                    {
                        return Err(Failure::KeyChanged);
                    }
                    key = Some((file, len));
                }
            }
            Err(source) => {
                // A record and payload that are both gone is the verified miss
                // of an old generation, not a fault.
                let miss = source.kind() == io::ErrorKind::NotFound
                    && !at(Step::Entry, present(&payload))?;
                if !miss {
                    return Err(Failure::Io {
                        step: Step::Entry,
                        source,
                    });
                }
            }
        }
    }
    // Cleanup can remove files after a switch. Never treat an old generation's
    // missing entry as a verified miss after that happens.
    let now = now()?;
    if now >= active.checked_until {
        return Err(Failure::LeaseExpired {
            checked_until: active.checked_until,
            now,
        });
    }
    if at(Step::TableStamp, Stamp::of(&sources.virtuals))? != active.virtuals {
        return Err(Failure::TableChanged);
    }
    if !serving()? {
        return Err(Failure::MarkerChanged);
    }
    if at(Step::ActiveStamp, Stamp::of(&active_path))? != active_stamp {
        return Err(Failure::ActiveChanged);
    }
    if expires_at.is_some_and(|expires| now >= expires) || (hash.is_some() && key.is_none()) {
        return Ok((404, None));
    }
    Ok((200, key))
}

fn present(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

fn now() -> Result<u64, Failure> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .map_err(|source| Failure::Io {
            step: Step::Clock,
            source: io::Error::other(source),
        })
}
