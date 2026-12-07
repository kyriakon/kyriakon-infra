//! Disposable Git acknowledgement probe. Not a production hook.
use std::{fs,io,process::{Command,Stdio}};
use std::io::{Read,Write};
use std::os::{fd::AsRawFd,unix::process::CommandExt};
const R:&str="/publishing-ack-fixture";
const REPO:&str="/publishing-ack-fixture/repo.git";
const REF:&str="refs/heads/main";
const UID:u32=20001;
unsafe extern "C" { fn getuid()->u32; fn flock(fd:i32,op:i32)->i32; }
fn check(b:bool,s:&str)->io::Result<()>{
    if b {Ok(())} else {Err(io::Error::other(s.to_owned()))}
}
fn git()->Command{
    let mut c=Command::new("/usr/local/bin/git");
    c.env_clear().env("PATH","/usr/local/bin:/usr/bin:/bin")
        .env("HOME","/nonexistent").env("GIT_CONFIG_NOSYSTEM","1")
        .env("GIT_CONFIG_GLOBAL","/dev/null").env("GIT_NO_REPLACE_OBJECTS","1")
        .uid(UID).gid(UID).arg("-c").arg(format!("safe.directory={REPO}")).arg(format!("--git-dir={REPO}"));
    c
}
fn output(args:&[&str],max:usize)->io::Result<Vec<u8>>{
    let mut c=git().args(args).stdin(Stdio::null()).stdout(Stdio::piped()).spawn()?;
    let mut b=Vec::new();
    c.stdout.take().unwrap().take(max as u64+1).read_to_end(&mut b)?;
    check(c.wait()?.success() && b.len()<=max,"git failed or output limit")?;
    Ok(b)
}
fn oid(s:&str)->io::Result<&str>{
    let s=s.trim_end_matches('\n');
    check(s.len()==40 && s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)),"oid")?;
    Ok(s)
}
fn head()->io::Result<String>{
    Ok(oid(&String::from_utf8(output(&["rev-parse",REF],41)?).map_err(io::Error::other)?)?.to_owned())
}
fn active()->io::Result<String>{
    Ok(oid(&fs::read_to_string(format!("{R}/control/current"))?)?.to_owned())
}
fn synced(path:&str,bytes:&[u8])->io::Result<()>{
    let mut f=fs::OpenOptions::new().create_new(true).write(true).open(path)?;
    f.write_all(bytes)?;f.sync_all()
}
fn sync_dir()->io::Result<()>{fs::File::open(format!("{R}/control"))?.sync_all()}
fn activate()->io::Result<()>{
    check(unsafe{getuid()}==0,"root fixture only")?;
    let mut raw=Vec::new();io::stdin().take(83).read_to_end(&mut raw)?;
    check(raw.len()==82,"request size")?;
    let text=std::str::from_utf8(&raw).map_err(io::Error::other)?;
    let mut f=text.split_ascii_whitespace();
    let old=oid(f.next().ok_or(io::Error::other("old"))?)?;
    let new=oid(f.next().ok_or(io::Error::other("new"))?)?;
    check(f.next().is_none() && old!=new && head()?==old && active()?==old,"stale")?;
    check(!std::path::Path::new(&format!("{R}/control/pending")).exists(),"pending")?;
    let phase=fs::read_to_string(format!("{R}/control/phase"))?;
    check(phase!="reject\n","fixture validation rejected")?;
    output(&["merge-base","--is-ancestor",old,new],0)?;
    let listing=output(&["ls-tree",new],256)?;
    let line=std::str::from_utf8(&listing).map_err(io::Error::other)?;
    check(line.starts_with("100644 blob ") && line.ends_with("\tindex.gmi\n") && line.lines().count()==1,"fixture tree")?;
    let bytes=output(&["cat-file","blob",&format!("{new}:index.gmi")],4096)?;
    let dir=format!("{R}/control/{new}");
    fs::create_dir(&dir)?;
    synced(&format!("{dir}/index.gmi"),&bytes)?;
    fs::File::open(&dir)?.sync_all()?;
    synced(&format!("{R}/control/pending"),format!("{old} {new}\n").as_bytes())?;
    sync_dir()?;
    output(&["update-ref",REF,new,old],0)?;
    check(phase!="split\n","fixture interruption after ref")?;
    synced(&format!("{R}/control/next"),format!("{new}\n").as_bytes())?;
    fs::rename(format!("{R}/control/next"),format!("{R}/control/current"))?;
    sync_dir()?;
    fs::remove_file(format!("{R}/control/pending"))?;
    sync_dir()?;
    check(phase!="lost\n","fixture lost acknowledgement")?;
    Ok(())
}
fn packet(r:&mut impl Read)->io::Result<Option<Vec<u8>>>{
    let mut h=[0;4];r.read_exact(&mut h)?;
    let n=usize::from_str_radix(std::str::from_utf8(&h).map_err(io::Error::other)?,16).map_err(io::Error::other)?;
    if n==0{return Ok(None)}
    check((4..=1024).contains(&n),"packet bound")?;
    let mut p=vec![0;n-4];r.read_exact(&mut p)?;Ok(Some(p))
}
fn send(w:&mut impl Write,b:&[u8])->io::Result<()>{
    write!(w,"{:04x}",b.len()+4)?;w.write_all(b)
}
fn hook()->io::Result<()>{
    check(unsafe{getuid()}==UID,"member hook")?;
    let mut r=io::stdin().lock();let mut w=io::stdout().lock();
    let v=packet(&mut r)?.ok_or(io::Error::other("version"))?;
    check(v.starts_with(b"version=1") && packet(&mut r)?.is_none(),"version")?;
    send(&mut w,b"version=1")?;w.write_all(b"0000")?;w.flush()?;
    let mut cmds=Vec::new();
    while let Some(p)=packet(&mut r)? {
        check(cmds.len()<8,"command limit")?;
        let s=String::from_utf8(p).map_err(io::Error::other)?;
        let f:Vec<_>=s.split_ascii_whitespace().collect();
        check(f.len()==3,"command")?;
        let old=oid(f[0])?.to_owned();let new=oid(f[1])?.to_owned();
        let name=f[2].to_owned();
        check(name.starts_with("refs/") && name.len()<128,"ref")?;
        cmds.push((old,new,name));
    }
    let mut success=false;
    if cmds.len()==1 && cmds[0].2==REF && cmds[0].0!="0".repeat(40) && cmds[0].1!="0".repeat(40) {
        let mut c=Command::new("/usr/bin/doas").args(["-n",&format!("{R}/helper"),"activate"])
            .stdin(Stdio::piped()).stdout(Stdio::null()).spawn()?;
        c.stdin.take().unwrap().write_all(format!("{} {}\n",cmds[0].0,cmds[0].1).as_bytes())?;
        success=c.wait()?.success();
    }
    for (_,_,name) in cmds {
        let line=if success {format!("ok {name}")} else {format!("ng {name} publication refused")};
        send(&mut w,line.as_bytes())?;
    }
    w.write_all(b"0000")?;w.flush()
}
fn run()->io::Result<()>{
    let a:Vec<_>=std::env::args().collect();
    if a.len()==1 && a[0].ends_with("/proc-receive"){return hook()}
    if a.len()==2 && a[1]=="activate"{return activate()}
    check(a.len()==3 && a[1]=="receive" && a[2]==REPO && unsafe{getuid()}==0,"fixture receiver")?;
    let gate=fs::File::open(format!("{R}/control/gate"))?;
    check(unsafe{flock(gate.as_raw_fd(),2|4)}==0,"busy")?;
    check(head()?==active()? && !std::path::Path::new(&format!("{R}/control/pending")).exists(),"unreconciled publication")?;
    check(git().arg("receive-pack").arg(REPO).status()?.success(),"receive failed")
}
fn main(){if let Err(e)=run(){eprintln!("REFUSE {e}");std::process::exit(77)}}
