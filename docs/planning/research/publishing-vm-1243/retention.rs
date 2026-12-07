//! Disposable OpenBSD quota and reader-lifetime model.
use std::{fs,io};
use std::io::{Read,Write};
use std::os::{fd::AsRawFd,unix::fs::{MetadataExt,OpenOptionsExt}};
use std::ffi::CString;
const ROOT:&str="/publishing-retention-fixture/mnt";
const PUB:&str="/publishing-retention-fixture/mnt/published";
const UID:u32=20001;
const READER:u32=20003;
#[repr(C)]
#[derive(Default)]
struct Quota { bhard:u32,bsoft:u32,blocks:u32,ihard:u32,isoft:u32,inodes:u32,btime:u32,itime:u32 }
unsafe extern "C" {
    fn getuid()->u32;
    fn quotactl(path:*const i8,cmd:i32,id:i32,addr:*mut u8)->i32;
    fn flock(fd:i32,op:i32)->i32;
    fn pledge(p:*const i8,e:*const i8)->i32;
    fn unveil(p:*const i8,m:*const i8)->i32;
}
fn ok(b:bool,s:&str)->io::Result<()> {if b {Ok(())}else{Err(io::Error::other(s.to_owned()))}}
fn qcall(cmd:i32,id:i32,p:*mut u8)->io::Result<()> {
    let root=CString::new(ROOT).unwrap();
    if unsafe{quotactl(root.as_ptr(),cmd<<8,id,p)}==0 {Ok(())}else{Err(io::Error::last_os_error())}
}
fn quota(mode:&str)->io::Result<()> {
    ok(unsafe{getuid()}==0,"quota root")?;
    let mut q=Quota::default();
    if mode=="off"{return qcall(0x200,0,std::ptr::null_mut())}
    if mode=="init"{
        let path=CString::new(format!("{ROOT}/quota.user")).unwrap();
        fs::OpenOptions::new().create_new(true).write(true).mode(0o600).open(format!("{ROOT}/quota.user"))?;
        qcall(0x100,0,path.as_ptr() as *mut u8)?;
        q.bhard=128;q.ihard=64;
        qcall(0x400,UID as i32,(&mut q as *mut Quota).cast())?;
    }
    qcall(0x300,UID as i32,(&mut q as *mut Quota).cast())?;
    if mode=="inode" {
        q.ihard=q.inodes+2;
        qcall(0x400,UID as i32,(&mut q as *mut Quota).cast())?;
    }
    println!("{} {} {} {}",q.blocks,q.inodes,q.bhard,q.ihard);Ok(())
}
fn guard(op:i32)->io::Result<fs::File>{
    let f=fs::OpenOptions::new().read(true).custom_flags(0x100|4).open(format!("{PUB}/guard"))?;
    let m=f.metadata()?;ok(m.is_file()&&m.uid()==0&&m.mode()&0o022==0,"guard")?;
    if unsafe{flock(f.as_raw_fd(),op|4)}!=0{return Err(io::Error::last_os_error())}
    Ok(f)
}
fn current()->io::Result<String>{
    let p=fs::read_to_string(format!("{PUB}/current"))?;
    ok(matches!(p.as_str(),"a\n"|"b\n"|"c\n"),"pointer")?;
    Ok(p.trim_end().to_owned())
}
fn read(mode:&str)->io::Result<()>{
    ok(unsafe{getuid()}==READER,"reader uid")?;
    let p=CString::new(PUB).unwrap();
    ok(unsafe{unveil(p.as_ptr(),c"r".as_ptr())==0 && unveil(std::ptr::null(),std::ptr::null())==0 && pledge(c"stdio rpath flock".as_ptr(),std::ptr::null())==0},"sandbox")?;
    let _lease=guard(1)?;
    let generation=current()?;
    if mode=="pause" {println!("READY {generation}");io::stdout().flush()?;io::stdin().read_exact(&mut [0])?;}
    let mut f=fs::OpenOptions::new().read(true).custom_flags(0x100|4).open(format!("{PUB}/{generation}/index.gmi"))?;
    let mut data=Vec::new();Read::by_ref(&mut f).take(24577).read_to_end(&mut data)?;
    ok(data.len()==24576,"page length")?;
    ok(data.iter().all(|b|*b==generation.as_bytes()[0]),"page bytes")?;
    println!("PASS read {generation}");Ok(())
}
fn collect(generation:&str)->io::Result<()>{
    ok(unsafe{getuid()}==0 && matches!(generation,"a"|"b"|"c"),"collector")?;
    let _lease=guard(2)?;
    ok(current()?!=generation,"active generation")?;
    fs::remove_dir_all(format!("{PUB}/{generation}"))?;
    println!("PASS collected {generation}");Ok(())
}
fn stage(generation:&str)->io::Result<()>{
    ok(unsafe{getuid()}==UID && matches!(generation,"a"|"b"|"c"),"stage uid")?;
    let path=format!("{ROOT}/stage");
    let mut f=fs::OpenOptions::new().create_new(true).write(true).mode(0o644).open(format!("{path}/index.gmi"))?;
    for _ in 0..6 {f.write_all(&[generation.as_bytes()[0];4096])?;}
    f.sync_all()
}
fn run()->io::Result<()>{
    let a:Vec<_>=std::env::args().collect();ok(a.len()==3,"args")?;
    match a[1].as_str(){"quota"=>quota(&a[2]),"read"=>read(&a[2]),"collect"=>collect(&a[2]),"stage"=>stage(&a[2]),_=>Err(io::Error::other("mode"))}
}
fn main(){if let Err(e)=run(){eprintln!("REFUSE {e}");std::process::exit(77)}}
