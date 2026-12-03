use std::fs::{self, File};
use std::io;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use kyriakon_control_core::fastcgi::{Answer, Http, Reply, Request};
use kyriakon_control_core::flow::validate::username_shape;
use kyriakon_control_core::wkd::{self, Active, Entry, Sources, Stamp, MAX_KEY, NAMESPACE};

pub(super) fn reserved(path: &str) -> bool {
    path.strip_prefix(NAMESPACE)
        .is_some_and(|suffix| suffix.is_empty() || suffix.starts_with('/'))
}

pub(super) fn answer(
    root: &Path,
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
            (Some(sources), Some("/policy")) => lookup(root, sources, None).unwrap_or((503, None)),
            (Some(sources), Some(suffix)) => suffix
                .strip_prefix("/hu/")
                .filter(|hash| wkd::valid_hash(hash))
                .map_or((404, None), |hash| {
                    lookup(root, sources, Some(hash)).unwrap_or((503, None))
                }),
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

fn lookup(
    root: &Path,
    sources: &Sources,
    hash: Option<&str>,
) -> io::Result<(u16, Option<(File, u64)>)> {
    let directory = wkd::directory(root);
    if !wkd::enabled(&directory)? {
        return Ok((404, None));
    }
    let active_path = directory.join("active");
    let active_stamp = Stamp::of(&active_path)?;
    let active: Active = wkd::read_json(&active_path)?;
    let started_at = now()?;
    if started_at >= active.checked_until || !wkd::valid_generation(&active.generation) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let generation = directory.join(&active.generation);
    if !fs::symlink_metadata(&generation)?.is_dir() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut expires_at = None;
    let mut key = None;
    if let Some(hash) = hash {
        if present(&generation.join(format!("{hash}.fault")))? {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let record = generation.join(format!("{hash}.json"));
        let payload = generation.join(format!("{hash}.pgp"));
        match wkd::read_json::<Entry>(&record) {
            Ok(entry) => {
                if username_shape(&entry.account).is_some() || entry.instance.is_empty() {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                expires_at = entry.expires_at;
                if expires_at.is_none_or(|expires| started_at < expires) {
                    let file = wkd::open_regular(&payload)?;
                    let len = file.metadata()?.len();
                    if len == 0
                        || len > MAX_KEY as u64
                        || Stamp::of(&sources.key(&entry.account))? != entry.source
                    {
                        return Err(io::ErrorKind::InvalidData.into());
                    }
                    key = Some((file, len));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound && !present(&payload)? => (),
            Err(e) => return Err(e),
        }
    }
    // Cleanup can remove files after a switch. Never treat an old generation's
    // missing entry as a verified miss after that happens.
    let now = now()?;
    if now >= active.checked_until
        || Stamp::of(&sources.virtuals)? != active.virtuals
        || !wkd::enabled(&directory)?
        || Stamp::of(&active_path)? != active_stamp
    {
        return Err(io::ErrorKind::InvalidData.into());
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

fn now() -> io::Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .map_err(io::Error::other)
}
