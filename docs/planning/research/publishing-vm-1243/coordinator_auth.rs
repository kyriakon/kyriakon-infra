//! Rust-only authentication logic for the isolated OpenBSD fixture.
use std::{fs, io, time::{SystemTime, UNIX_EPOCH}};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
unsafe extern "C" {
    fn SHA256Data(data: *const u8, len: usize, out: *mut u8) -> *mut u8;
    fn timingsafe_bcmp(a: *const u8, b: *const u8, len: usize) -> i32;
}
fn deny() -> io::Error { io::Error::other("authorization refused") }
fn record(path: &str) -> io::Result<String> {
    // OpenBSD O_NOFOLLOW | O_NONBLOCK; fixed root-owned parent.
    let f = fs::OpenOptions::new().read(true).custom_flags(0x100 | 4).open(path)?;
    let m = f.metadata()?;
    if !m.is_file() || m.uid() != 0 || m.mode() & 0o022 != 0 || m.len() > 256 {
        return Err(deny());
    }
    let mut s = String::new();
    f.take(257).read_to_string(&mut s)?;
    if s.len() > 256 { return Err(deny()); }
    Ok(s)
}
fn hex(c: u8) -> bool { c.is_ascii_digit() || (b'a'..=b'f').contains(&c) }
pub fn verify(root: &str, h: &[u8]) -> io::Result<()> {
    if h.len() != 71 || !h[..64].iter().copied().all(hex)
        || h[64..67] != *b"\nW\n" || h[68] != b'\n' || h[70] != b'\n' {
        return Err(deny());
    }
    let grant = record(&format!("{root}/grant"))?;
    let state = record(&format!("{root}/state"))?;
    let g: Vec<_> = grant.split_ascii_whitespace().collect();
    let s: Vec<_> = state.split_ascii_whitespace().collect();
    if g.len() != 7 || s.len() != 3 || g[0].len() != 64
        || !g[0].bytes().all(hex) || g[1] != "Y" || g[2] != "W"
        || !matches!(s[0], "A" | "C") || g[3] != s[1] || g[4] != s[2]
        || s[1].as_bytes() != &h[67..68] || s[2].as_bytes() != &h[69..70] {
        return Err(deny());
    }
    let expiry = g[6].parse::<u64>().map_err(|_| deny())?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| deny())?.as_secs();
    if !((g[5] == "N" && expiry == 0) || (g[5] == "T" && expiry > now)) {
        return Err(deny());
    }
    let mut digest = [0u8; 65];
    // OpenBSD libc SHA256Data writes 64 hex bytes and a terminating NUL.
    let result = unsafe { SHA256Data(h.as_ptr(), 64, digest.as_mut_ptr()) };
    if result.is_null() || unsafe { timingsafe_bcmp(digest.as_ptr(), g[0].as_ptr(), 64) } != 0 {
        return Err(deny());
    }
    Ok(())
}
