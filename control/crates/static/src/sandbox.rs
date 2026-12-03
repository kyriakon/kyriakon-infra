//! The content responder's narrowed view.
//!
//! The responder reads member trees under `root`, the host-to-tree map at
//! `hosts`, and, when configured, the WKD source paths. Both sockets are bound
//! before this runs, so the process needs no write access to their directories.
//! On OpenBSD the calls are enforced; elsewhere `restrict` is a no-op so the
//! acceptance suite can run the real binary on a workstation.

use std::path::Path;

use kyriakon_control_core::sandbox;
use kyriakon_control_core::wkd::Sources;

/// Unveil the readable paths, lock the list, probe the static roots, then pledge the
/// syscalls a request uses: stdio for the connection and the served file,
/// rpath for the tree, and unix for accept on the already-bound listeners.
pub fn restrict(root: &Path, hosts: &Path, wkd: Option<&Sources>) -> Result<(), sandbox::Error> {
    let root = sandbox::path(root, "root")?;
    let hosts = sandbox::path(hosts, "hosts")?;
    sandbox::unveil(root, "r")?;
    sandbox::unveil(hosts, "r")?;
    if let Some(sources) = wkd {
        sandbox::unveil(sandbox::path(&sources.virtuals, "wkd.virtuals")?, "r")?;
        sandbox::unveil(sandbox::path(&sources.keyring_dir, "wkd.keyring_dir")?, "r")?;
    }
    sandbox::lock()?;
    sandbox::probe(root)?;
    sandbox::probe(hosts)?;
    sandbox::pledge("stdio rpath unix")
}
