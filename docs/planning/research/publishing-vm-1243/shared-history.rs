//! Disposable shared history model; not an installed service.
use std::{fs,io,process::{Command,Stdio}};
use std::io::{Read,Write};
use std::os::unix::process::CommandExt;
const R:&str="/publishing-shared-history";
const REPO:&str="/publishing-shared-history/repo.git";
const UID:u32=20001;
fn check(b:bool,s:&str)->io::Result<()> {
    if b {Ok(())} else {Err(io::Error::other(s.to_owned()))}
}
fn git()->Command {
    let mut c=Command::new("/usr/local/bin/git");
    c.env_clear().env("PATH","/usr/local/bin:/usr/bin:/bin")
        .env("HOME","/nonexistent").env("GIT_CONFIG_NOSYSTEM","1")
        .env("GIT_CONFIG_GLOBAL","/dev/null").env("GIT_NO_REPLACE_OBJECTS","1")
        .env("GIT_AUTHOR_NAME","Fixture").env("GIT_AUTHOR_EMAIL","fixture@example.invalid")
        .env("GIT_COMMITTER_NAME","Fixture").env("GIT_COMMITTER_EMAIL","fixture@example.invalid")
        .uid(UID).gid(UID).arg(format!("--git-dir={REPO}"));
    c
}
fn invoke(args:&[&str],bytes:&[u8])->io::Result<String>{
    let mut c=git().args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()?;
    c.stdin.take().unwrap().write_all(bytes)?;
    let o=c.wait_with_output()?;
    check(o.status.success(),"git failed")?;
    check(o.stdout.len()<=8192,"fixture output bound")?;
    String::from_utf8(o.stdout).map_err(io::Error::other)
}
fn oid(s:&str)->io::Result<&str>{
    let s=s.trim_end_matches('\n');
    check(s.len()==40 && s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)),"oid")?;
    Ok(s)
}
fn head()->io::Result<String>{Ok(oid(&invoke(&["rev-parse","refs/heads/main"],b"")?)?.to_owned())}
fn active()->io::Result<String>{
    Ok(oid(&fs::read_to_string(format!("{R}/control/current"))?)?.to_owned())
}
fn sync(path:&str,bytes:&[u8])->io::Result<()> {
    let mut f=fs::OpenOptions::new().create_new(true).write(true).open(path)?;
    f.write_all(bytes)?;f.sync_all()
}
fn activate(old:&str,new:&str,kind:&str)->io::Result<()>{
    let dir=format!("{R}/control/{new}");
    fs::create_dir(&dir)?;
    let data=invoke(&["cat-file","blob",&format!("{new}:index.gmi")],b"")?;
    sync(&format!("{dir}/index.gmi"),data.as_bytes())?;
    sync(&format!("{dir}/event"),format!("{old} {kind}\n").as_bytes())?;
    fs::File::open(&dir)?.sync_all()?;
    fs::File::open(format!("{R}/control"))?.sync_all()?;
    sync(&format!("{R}/control/next"),format!("{new}\n").as_bytes())?;
    fs::rename(format!("{R}/control/next"),format!("{R}/control/current"))?;
    fs::File::open(format!("{R}/control"))?.sync_all()?;
    println!("{new}");Ok(())
}
fn publish(kind:&str,base:&str)->io::Result<()> {
    let base=oid(base)?;
    check(active()?==base,"stale accepted base")?;
    let h=head()?;
    if kind=="native" {
        check(h!=base,"already accepted")?;
        invoke(&["merge-base","--is-ancestor",base,&h],b"")?;
        return activate(base,&h,kind);
    }
    check(matches!(kind,"sftp"|"browser"|"mcp"),"source")?;
    check(h==base,"received but unaccepted commits exist")?;
    let mut bytes=Vec::new();
    fs::File::open(format!("{R}/control/sealed"))?.take(4097).read_to_end(&mut bytes)?;
    check(bytes.len()<=4096,"sealed bound")?;
    let b=invoke(&["hash-object","-w","--stdin"],&bytes)?;
    let tree=invoke(&["mktree"],format!("100644 blob {}\tindex.gmi\n",oid(&b)?).as_bytes())?;
    let commit=invoke(&["commit-tree",oid(&tree)?,"-p",base,"-m",kind],b"")?;
    let new=oid(&commit)?;
    invoke(&["update-ref","refs/heads/main",new,base],b"")?;
    activate(base,new,kind)
}
fn run()->io::Result<()> {
    let a:Vec<_>=std::env::args().collect();
    if a.len()==3 && a[1]=="receive" && a[2]==REPO {
        let before=head()?;
        let status=git().arg("receive-pack").arg(REPO).status()?;
        check(status.success(),"receive failed")?;
        if head()?==before { return Ok(()); }
        // Deliberate late failure, after Git has sent ref status.
        return Err(io::Error::other("fixture late activation failure"));
    }
    check(a.len()==3,"args")?;
    publish(&a[1],&a[2])
}
fn main(){if let Err(e)=run(){eprintln!("REFUSE {e}");std::process::exit(77);}}
