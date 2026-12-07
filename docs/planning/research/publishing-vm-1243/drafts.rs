//! Disposable Rust SFTP admission/SSH publish probe. Never install.
use std::{fs, io, process::{Command, Stdio}};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::{fs::{MetadataExt, OpenOptionsExt}, process::CommandExt};
use std::ffi::CString;
const ROOT: &str = "/publishing-drafts-fixture";
const JAIL: &str = "/publishing-drafts-fixture/jail";
const GUARD: &str = "/publishing-drafts-fixture/control/guard";
const UID: u32 = 20001;
const LOCK_SH: i32 = 1;
const LOCK_EX: i32 = 2;
const LOCK_NB: i32 = 4;
const F_SETFD: i32 = 2;
const O_NOFOLLOW: i32 = 0x100;
const O_NONBLOCK: i32 = 4;
unsafe extern "C" {
    fn getuid() -> u32;
    fn flock(fd: i32, op: i32) -> i32;
    fn fcntl(fd: i32, cmd: i32, ...) -> i32;
    fn chroot(path: *const i8) -> i32;
    fn chdir(path: *const i8) -> i32;
    fn setgroups(n: i32, groups: *const u32) -> i32;
    fn setresgid(r: u32, e: u32, s: u32) -> i32;
    fn setresuid(r: u32, e: u32, s: u32) -> i32;
    fn closefrom(fd: i32);
    fn pledge(p: *const i8, e: *const i8) -> i32;
    fn unveil(path: *const i8, perms: *const i8) -> i32;
    fn alarm(seconds: u32) -> u32;
}
fn ok(b: bool, msg: &str) -> io::Result<()> {
    if b { Ok(()) } else { Err(io::Error::other(msg.to_owned())) }
}
fn lock(op: i32) -> io::Result<fs::File> {
    let f = fs::OpenOptions::new().read(true).custom_flags(O_NOFOLLOW|O_NONBLOCK).open(GUARD)?;
    let m = f.metadata()?;
    ok(m.is_file() && m.uid()==0 && m.mode()&0o022==0, "guard")?;
    ok(unsafe { flock(f.as_raw_fd(),op|LOCK_NB) }==0,"busy drafts")?;
    Ok(f)
}
fn enter() -> io::Result<()> {
    let path=CString::new(JAIL).unwrap();
    ok(unsafe { chroot(path.as_ptr())==0 && chdir(c"/".as_ptr())==0 },"chroot")?;
    ok(unsafe { setgroups(1,&UID)==0 && setresgid(UID,UID,UID)==0 && setresuid(UID,UID,UID)==0 },"uid drop")
}
fn sftp() -> io::Result<()> {
    let guard=lock(LOCK_SH)?;
    let fd=guard.as_raw_fd();
    ok(fd==3,"fixture guard descriptor")?;
    unsafe { closefrom(4); }
    ok(unsafe { fcntl(fd,F_SETFD,0) }==0,"inherit lock")?;
    enter()?;
    let err=Command::new("/bin/sftp-server").args(["-d","/drafts","-u","0077"])
        .env_clear().env("PATH","/bin").exec();
    Err(err)
}
fn snapshot() -> io::Result<()> {
    unsafe { closefrom(3); alarm(5); }
    enter()?;
    ok(unsafe { unveil(c"/drafts".as_ptr(),c"r".as_ptr())==0
        && unveil(std::ptr::null(),std::ptr::null())==0
        && pledge(c"stdio rpath".as_ptr(),std::ptr::null())==0 },"sandbox")?;
    let mut out=io::stdout().lock();
    for path in ["/drafts/index.html","/drafts/index.gmi"] {
        let f=fs::OpenOptions::new().read(true).custom_flags(O_NOFOLLOW|O_NONBLOCK).open(path)?;
        let m=f.metadata()?;
        ok(m.is_file() && m.uid()==UID && m.nlink()==1 && m.len()<=4096,"draft type/size")?;
        let mut bytes=Vec::new();
        f.take(4097).read_to_end(&mut bytes)?;
        ok(bytes.len() as u64==m.len(),"draft length")?;
        out.write_all(&(bytes.len() as u32).to_be_bytes())?;
        out.write_all(&bytes)?;
    }
    Ok(())
}
fn publish() -> io::Result<()> {
    let _guard=lock(LOCK_EX)?;
    let mut child=Command::new(format!("{ROOT}/helper")).arg("snapshot")
        .env_clear().stdin(Stdio::null()).stdout(Stdio::piped()).spawn()?;
    let mut bytes=Vec::new();
    child.stdout.take().ok_or(io::Error::other("pipe"))?.take(8201).read_to_end(&mut bytes)?;
    ok(child.wait()?.success() && bytes.len()<=8200,"snapshot refused")?;
    let mut data=bytes.as_slice();
    for name in ["index.html","index.gmi"] {
        let mut n=[0;4]; data.read_exact(&mut n)?;
        let n=u32::from_be_bytes(n) as usize;
        ok(n<=4096 && data.len()>=n,"snapshot frame")?;
        let (file,rest)=data.split_at(n);
        fs::write(format!("{ROOT}/control/{name}"),file)?;
        data=rest;
    }
    ok(data.is_empty(),"trailing data")?;
    println!("PASS sealed draft snapshot");
    Ok(())
}
fn run() -> io::Result<()> {
    let args:Vec<_>=std::env::args().collect();
    if unsafe { getuid() }==0 {
        ok(args.len()==2,"fixed root invocation")?;
        return match args[1].as_str() {
            "sftp"=>sftp(), "publish"=>publish(), "snapshot"=>snapshot(),
            _=>Err(io::Error::other("unsupported operation"))
        };
    }
    ok(unsafe { getuid() }==UID && args.len()==3 && args[1]=="-c","member dispatch")?;
    let original=std::env::var("SSH_ORIGINAL_COMMAND").unwrap_or_default();
    let mode=match (args[2].as_str(),original.as_str()) {
        ("draft-sftp","/usr/libexec/sftp-server")=>"sftp",
        ("draft-publish","publish")=>"publish",
        _=>return Err(io::Error::other("unsupported SSH request"))
    };
    Err(Command::new("/usr/bin/doas").args(["-n",&format!("{ROOT}/helper"),mode]).exec())
}
fn main() {
    if let Err(e)=run() { eprintln!("REFUSE {e}"); std::process::exit(77); }
}
