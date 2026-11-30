// The generator CLI. The logic lives in src/lib.rs, which the browser page loads
// as WebAssembly, so this drives the same code from a shell and writes keys out
// for the client tests. The control plane uses `keygen-check` instead.

use keygen::{DEFAULT_USER_ID, Generated, check_public_key, generate_key, self_check};
use pgp::composed::{Deserializable, SignedPublicKey, SignedSecretKey};
use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// A fresh file at `path`, failing rather than truncating anything already there.
fn create_new(path: &Path) -> io::Result<fs::File> {
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| match e.kind() {
            io::ErrorKind::AlreadyExists => occupied(path),
            _ => e,
        })
}

fn occupied(path: &Path) -> io::Error {
    io::Error::new(
        io::ErrorKind::AlreadyExists,
        format!(
            "refusing to overwrite {}; move it aside first",
            path.display()
        ),
    )
}

/// Write both halves or neither. A key already in the directory is never
/// replaced, because the private half may be its only copy; `create_new` closes
/// the gap between a pre-flight check and a concurrent writer.
fn write_keypair(out: &Path, key: &Generated) -> io::Result<()> {
    fs::create_dir_all(out)?;
    let secret_path = out.join("secret.asc");
    let public_path = out.join("public.asc");
    for path in [&secret_path, &public_path] {
        if path.try_exists()? {
            return Err(occupied(path));
        }
    }

    let mut secret = create_new(&secret_path)?;
    let mut public = match create_new(&public_path) {
        Ok(file) => file,
        Err(e) => {
            drop(secret);
            let _ = fs::remove_file(&secret_path);
            return Err(e);
        }
    };

    let written = secret
        .write_all(key.secret_armor.as_bytes())
        .and_then(|()| public.write_all(key.public_armor.as_bytes()));
    drop(secret);
    drop(public);
    if let Err(e) = written {
        // Remove both so a failure cannot leave halves from two generations.
        let _ = fs::remove_file(&secret_path);
        let _ = fs::remove_file(&public_path);
        return Err(e);
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("--self-check") => {
            self_check()?;
            println!("self-check ok");
        }
        Some("dump") => {
            let raw = fs::read_to_string(args.get(2).cloned().unwrap())?;
            let (key, _) = SignedPublicKey::from_armor_single(raw.as_bytes())?;
            let mut sigs: Vec<(&str, &pgp::packet::Signature)> = Vec::new();
            for sig in &key.details.direct_signatures {
                sigs.push(("direct", sig));
            }
            for user in &key.details.users {
                for sig in &user.signatures {
                    sigs.push(("user", sig));
                }
            }
            for (where_, sig) in sigs {
                println!("{where_} signature, typ {:?}", sig.typ());
                if let Some(config) = sig.config() {
                    for subpacket in config.hashed_subpackets() {
                        println!("    {:?}", subpacket.data);
                    }
                }
            }
        }
        Some("check") => {
            let path = args.get(2).cloned().unwrap_or_else(|| "public.asc".into());
            let raw = fs::read_to_string(&path)?;
            let findings = check_public_key(&raw, now_secs())?;
            if findings.is_empty() {
                println!("OK   {path}");
            } else {
                println!("FAIL {path}");
                for finding in findings {
                    println!("     {finding}");
                }
            }
        }
        _ => {
            let variant = args.get(1).map(String::as_str).unwrap_or("ed25519");
            let out = args
                .get(2)
                .cloned()
                .unwrap_or_else(|| "/tmp/keygen-out".into());
            let out = Path::new(&out);
            let key = generate_key(
                variant,
                DEFAULT_USER_ID,
                Some("spike-passphrase-not-a-secret"),
            )?;
            write_keypair(out, &key)?;
            println!("{variant} {}", key.fingerprint);

            // Read back what was just written, so the round trip through the armor is
            // tested rather than assumed.
            let (parsed, _) = SignedSecretKey::from_armor_single(key.secret_armor.as_bytes())?;
            println!("  parsed, {} secret subkey(s)", parsed.secret_subkeys.len());
        }
    }
    Ok(())
}
