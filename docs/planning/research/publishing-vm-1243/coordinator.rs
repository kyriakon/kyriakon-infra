mod coordinator_auth;
// Disposable, single-site transaction probe. Not an installed service.
use std::{fs, io, path::Path, process::{Command, Stdio}};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
const ROOT: &str = "/publishing-coordinator-fixture";
const WORK: &str = "/publishing-coordinator-fixture/work";
const PUB: &str = "/publishing-coordinator-fixture/site/.published";
unsafe extern "C" {
    fn getuid() -> u32;
    fn flock(fd: i32, op: i32) -> i32;
    fn fchown(fd: i32, uid: u32, gid: u32) -> i32;
    fn alarm(seconds: u32) -> u32;
    fn kill(pid: i32, sig: i32) -> i32;
}
fn check(ok: bool, msg: &str) -> io::Result<()> {
    if ok { Ok(()) } else { Err(io::Error::other(msg.to_owned())) }
}
fn sync_dir(path: &str) -> io::Result<()> {
    fs::File::open(path)?.sync_all()
}
fn new_file(path: &str, data: &[u8], mode: u32, uid: u32, gid: u32) -> io::Result<()> {
    let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(mode).open(path)?;
    f.write_all(data)?;
    check(unsafe { fchown(f.as_raw_fd(), uid, gid) } == 0, "chown")?;
    f.set_permissions(fs::Permissions::from_mode(mode))?;
    f.sync_all()
}
fn directory(path: &str, uid: u32, gid: u32, mode: u32) -> io::Result<()> {
    fs::create_dir(path)?;
    let f = fs::File::open(path)?;
    check(unsafe { fchown(f.as_raw_fd(), uid, gid) } == 0, "chown dir")?;
    f.set_permissions(fs::Permissions::from_mode(mode))
}
fn cmd(path: &str) -> Command {
    let mut c = Command::new(path);
    c.env_clear().env("PATH", "/bin:/usr/bin:/usr/sbin:/sbin:/usr/local/bin");
    c
}
fn blob(path: &str) -> io::Result<Vec<u8>> {
    let m = fs::symlink_metadata(path)?;
    check(m.is_file() && m.uid() == 20001 && m.nlink() == 1 && m.len() <= 4096, "staged file")?;
    let f = fs::File::open(path)?;
    check(f.metadata()?.ino() == m.ino() && f.metadata()?.dev() == m.dev(), "inode")?;
    let mut data = Vec::new();
    f.take(4097).read_to_end(&mut data)?;
    check(data.len() as u64 == m.len(), "length")?;
    Ok(data)
}
fn crash(phase: &str) -> io::Result<()> {
    if fs::read_to_string(format!("{ROOT}/phase"))? == phase {
        println!("FIXTURE crash {phase}");
        io::stdout().flush()?;
        unsafe { kill(std::process::id() as i32, 9); }
        return Err(io::Error::other("kill failed"));
    }
    Ok(())
}
fn publish() -> io::Result<()> {
    check(unsafe { getuid() } == 0 && std::env::args_os().len() == 1, "fixed invocation")?;
    unsafe { alarm(60); }
    let mut request = [0u8; 112];
    io::stdin().read_exact(&mut request)?;
    check(io::stdin().read(&mut [0])? == 0, "trailing request")?;
    let oid = std::str::from_utf8(&request[71..111]).map_err(io::Error::other)?;
    check(request[111] == b'\n' && oid.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)), "oid")?;
    let lock = fs::File::open(format!("{WORK}/gate"))?;
    check(unsafe { flock(lock.as_raw_fd(), 2|4) } == 0, "busy gate")?;
    check(!Path::new(&format!("{WORK}/reservation")).exists(), "busy reservation")?;
    coordinator_auth::verify(ROOT, &request[..71])?;
    new_file(&format!("{WORK}/reservation"), oid.as_bytes(), 0o600, 0, 0)?;
    sync_dir(WORK)?;
    directory(&format!("{WORK}/jail"), 0, 0, 0o755)?;
    directory(&format!("{WORK}/jail/stage"), 20001, 20001, 0o700)?;
    let wire = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(format!("{WORK}/wire"))?;
    let export = format!("ulimit -d 65536; ulimit -t 5; ulimit -f 64; /usr/bin/perl {ROOT}/export.pl {ROOT}/gitjail/site.git {oid}");
    check(cmd("/usr/bin/su").args(["-m", "pubcoord", "-c", &export])
        .stdin(Stdio::null()).stdout(wire).status()?.success(), "export refused")?;
    let wire = fs::File::open(format!("{WORK}/wire"))?;
    check(cmd(&format!("{ROOT}/import")).arg(format!("{WORK}/jail"))
        .stdin(wire).status()?.success(), "import refused")?;
    let stage = format!("{WORK}/jail/stage");
    check(fs::read_dir(&stage)?.count() == 2, "expected two roots")?;
    for part in ["www", "gemini"] {
        let path = format!("{stage}/{part}");
        let m = fs::symlink_metadata(&path)?;
        check(m.is_dir() && m.uid() == 20001 && fs::read_dir(&path)?.count() == 1, "expected one page")?;
    }
    let web = blob(&format!("{stage}/www/index.html"))?;
    let gem = blob(&format!("{stage}/gemini/index.gmi"))?;
    let generation = format!("{PUB}/{oid}");
    directory(&generation, 0, 20003, 0o750)?;
    for part in ["www", "gemini"] {
        directory(&format!("{generation}/{part}"), 0, 20003, 0o750)?;
    }
    new_file(&format!("{generation}/www/index.html"), &web, 0o444, 20001, 20001)?;
    new_file(&format!("{generation}/gemini/index.gmi"), &gem, 0o444, 20001, 20001)?;
    new_file(&format!("{generation}/commit"), format!("{oid}\n").as_bytes(), 0o444, 0, 0)?;
    sync_dir(&format!("{generation}/www"))?;
    sync_dir(&format!("{generation}/gemini"))?;
    sync_dir(&generation)?;
    sync_dir(PUB)?;
    crash("before")?;
    new_file(&format!("{PUB}/next"), format!("{oid}\n").as_bytes(), 0o644, 0, 0)?;
    fs::rename(format!("{PUB}/next"), format!("{PUB}/current"))?;
    sync_dir(PUB)?;
    crash("after")?;
    fs::remove_dir_all(format!("{WORK}/jail"))?;
    fs::remove_file(format!("{WORK}/wire"))?;
    fs::remove_file(format!("{WORK}/reservation"))?;
    sync_dir(WORK)?;
    println!("PASS activated {oid}");
    Ok(())
}
fn main() {
    if let Err(e) = publish() {
        eprintln!("REFUSE {e}");
        std::process::exit(77);
    }
}
