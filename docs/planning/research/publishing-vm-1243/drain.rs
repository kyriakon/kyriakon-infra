//! Disposable Rust SFTP admission/SSH publish probe. Never install.
use std::{fs, io, process::{Command, Stdio}};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::{fs::{MetadataExt, OpenOptionsExt}, process::CommandExt};
use std::ffi::CString;
const ROOT: &str = "/publishing-drain-fixture";
const JAIL: &str = "/publishing-drain-fixture/jail";
const GUARD: &str = "/publishing-drain-fixture/control/guard";
const UID: u32 = 20001;
const LOCK_SH: i32 = 1;
const LOCK_EX: i32 = 2;
const LOCK_NB: i32 = 4;
const O_NOFOLLOW: i32 = 0x100;
const O_NONBLOCK: i32 = 4;
unsafe extern "C" {
    fn getuid() -> u32;
    fn flock(fd: i32, op: i32) -> i32;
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
fn named_lock(path: &str, op: i32) -> io::Result<fs::File> {
    let f = fs::OpenOptions::new().read(true).custom_flags(O_NOFOLLOW|O_NONBLOCK).open(path)?;
    let m = f.metadata()?;
    ok(m.is_file() && m.uid()==0 && m.mode()&0o022==0, "guard")?;
    ok(unsafe { flock(f.as_raw_fd(),op|LOCK_NB) }==0,"busy lifecycle")?;
    Ok(f)
}
fn gate()->io::Result<fs::File> {
    named_lock(&format!("{ROOT}/control/gate"),LOCK_EX)
}
fn state()->io::Result<String> {
    fs::read_to_string(format!("{ROOT}/control/status"))
}
fn set_state(value:&str)->io::Result<()> {
    let next=format!("{ROOT}/control/next");
    let mut f=fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&next)?;
    f.write_all(value.as_bytes())?;
    f.sync_all()?;
    fs::rename(next,format!("{ROOT}/control/status"))?;
    fs::File::open(format!("{ROOT}/control"))?.sync_all()
}
fn eligible()->io::Result<()> {
    ok(matches!(state()?.as_str(),"active"|"closing"),"account not writable")
}
fn lock(op:i32)->io::Result<fs::File> {
    let _gate=gate()?;
    eligible()?;
    named_lock(GUARD,op)
}
fn transition(action:&str)->io::Result<()> {
    let _gate=gate()?;
    match action {
        "begin-lapse" => {eligible()?;set_state("draining-lapse")},
        "begin-suspend" => {eligible()?;set_state("draining-suspend")},
        "begin-delete" => {set_state("draining-delete")},
        "finish" => {
            let _drain=named_lock(GUARD,LOCK_EX)?;
            ok(!std::path::Path::new(&format!("{ROOT}/control/reservation")).exists(),"unresolved reservation")?;
            let final_state=match state()?.as_str(){
                "draining-lapse"=>"lapsed","draining-suspend"=>"suspended",
                "draining-delete"=>"deleted",_=>return Err(io::Error::other("not draining"))
            };
            set_state(final_state)
        }
        "resume" => {
            let _drain=named_lock(GUARD,LOCK_EX)?;
            ok(!std::path::Path::new(&format!("{ROOT}/control/reservation")).exists(),"unresolved reservation")?;
            ok(matches!(state()?.as_str(),"lapsed"|"suspended"),"cannot resume")?;
            set_state("active")
        }
        "closing" => {eligible()?;set_state("closing")},
        _=>Err(io::Error::other("transition"))
    }
}
fn git_child()->io::Result<()> {
    unsafe {closefrom(3);}
    ok(unsafe { setgroups(1,&UID)==0 && setresgid(UID,UID,UID)==0 && setresuid(UID,UID,UID)==0 },"uid drop")?;
    Err(Command::new("/usr/local/bin/git").args(["receive-pack",&format!("{ROOT}/repo.git")])
        .env_clear().env("PATH","/usr/local/bin:/bin:/usr/bin").exec())
}
fn hold()->io::Result<()> {
    let _lease=lock(LOCK_SH)?;
    println!("READY worker");io::stdout().flush()?;
    io::stdin().read_exact(&mut [0])?;
    let _gate=gate()?;
    eligible()?;
    fs::write(format!("{ROOT}/control/activated"),b"new")?;
    Ok(())
}
fn public()->io::Result<()> {
    let _gate=gate()?;
    ok(matches!(state()?.as_str(),"active"|"closing"|"lapsed"|"draining-lapse"),"public offline")?;
    println!("PASS public eligible");
    Ok(())
}
fn enter() -> io::Result<()> {
    let path=CString::new(JAIL).unwrap();
    ok(unsafe { chroot(path.as_ptr())==0 && chdir(c"/".as_ptr())==0 },"chroot")?;
    ok(unsafe { setgroups(1,&UID)==0 && setresgid(UID,UID,UID)==0 && setresuid(UID,UID,UID)==0 },"uid drop")
}
fn sftp_child() -> io::Result<()> {
    unsafe {closefrom(3);}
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
    let _gate=gate()?;
    eligible()?;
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
            "sftp"=>supervise("sftp-child"), "sftp-child"=>sftp_child(), "publish"=>publish(), "snapshot"=>snapshot(),
            "git"=>supervise("git-child"), "git-child"=>git_child(), "hold-supervised"=>supervise("hold-child"), "hold-child"=>hold_child(), "hold"=>hold(), "public"=>public(),
            "begin-lapse"|"begin-suspend"|"begin-delete"|"finish"|"resume"|"closing"=>transition(&args[1]),
            _=>Err(io::Error::other("unsupported operation"))
        };
    }
    ok(unsafe { getuid() }==UID && args.len()==3 && args[1]=="-c","member dispatch")?;
    let original=std::env::var("SSH_ORIGINAL_COMMAND").unwrap_or_default();
    let mode=match (args[2].as_str(),original.as_str()) {
        ("draft-sftp","/usr/libexec/sftp-server")=>"sftp",
        ("draft-publish","publish")=>"publish",
        ("draft-publish","git-receive-pack '/publishing-drain-fixture/repo.git'")=>"git",
        _=>return Err(io::Error::other("unsupported SSH request"))
    };
    Err(Command::new("/usr/bin/doas").args(["-n",&format!("{ROOT}/helper"),mode]).exec())
}
fn main() {
    if let Err(e)=run() { eprintln!("REFUSE {e}"); std::process::exit(77); }
}
fn supervise(mode:&str)->io::Result<()> {
    let lease=lock(LOCK_SH)?;
    let path=format!("{ROOT}/control/reservation");
    {
        let _gate=gate()?;
        eligible()?;
        let mut f=fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path)?;
        f.write_all(mode.as_bytes())?;
        f.sync_all()?;
        fs::File::open(format!("{ROOT}/control"))?.sync_all()?;
    }
    let mut child=Command::new(format!("{ROOT}/helper")).arg(mode).env_clear().spawn()?;
    let start=std::time::Instant::now();
    let status=loop {
        if let Some(s)=child.try_wait()? {break s;}
        if !matches!(state()?.as_str(),"active"|"closing") || start.elapsed().as_secs()>=20 {
            child.kill()?;
            break child.wait()?;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    };
    // Only valid for this direct, controlled, non-forking fixture child.
    let _gate=gate()?;
    fs::remove_file(path)?;
    fs::File::open(format!("{ROOT}/control"))?.sync_all()?;
    drop(lease);
    ok(status.success(),"session ended")
}
fn hold_child()->io::Result<()> {
    unsafe {closefrom(3);alarm(6);}
    enter()?;
    ok(unsafe {pledge(c"stdio".as_ptr(),std::ptr::null())==0},"pledge")?;
    println!("READY child {}",std::process::id());
    io::stdout().flush()?;
    io::stdin().read_exact(&mut [0])
}
