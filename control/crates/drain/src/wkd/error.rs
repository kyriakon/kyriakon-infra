use std::fmt;
use std::io;
use std::path::PathBuf;
use std::time::Duration;

#[derive(Debug)]
pub enum Error {
    AccountNameMismatch {
        directory: String,
        recorded: String,
    },
    AmbiguousRoute {
        domain: String,
        path: PathBuf,
    },
    RouteTableChanged {
        path: PathBuf,
    },
    SourceKeyChanged {
        path: PathBuf,
    },
    SourceKeyTooLarge {
        path: PathBuf,
        limit: u64,
    },
    EmptyCertificate {
        path: PathBuf,
    },
    CertificateTooLarge {
        path: PathBuf,
        limit: usize,
    },
    ReconcileTimedOut {
        domain: String,
        budget: Duration,
    },
    VerifyKeyTimedOut {
        path: PathBuf,
        budget: Duration,
    },
    VhostMissing {
        domain: String,
        path: PathBuf,
    },
    VhostNotServing {
        domain: String,
        path: PathBuf,
    },
    ResolverFailed {
        domain: String,
        name: String,
        record_type: &'static str,
        source: io::Error,
    },
    ResolverRefused {
        domain: String,
        name: String,
        record_type: &'static str,
        stderr: String,
    },
    AdvancedNameResolves {
        domain: String,
        name: String,
        record_type: &'static str,
    },
    RefreshStateUnreadable {
        username: String,
        source: serde_json::Error,
    },
    RefreshStateStale {
        username: String,
    },
    RefreshAddressUnbound {
        account: String,
        address: String,
    },
    RefreshIdentityIneligible {
        account: String,
        address: String,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AccountNameMismatch {
                directory,
                recorded,
            } => write!(
                f,
                "WKD account {directory:?} contains a record for {recorded:?}"
            ),
            Self::AmbiguousRoute { domain, path } => {
                write!(
                    f,
                    "the WKD address has no unique target for {domain} in {}",
                    path.display()
                )
            }
            Self::RouteTableChanged { path } => {
                write!(f, "{} changed while building the WKD view", path.display())
            }
            Self::SourceKeyChanged { path } => write!(
                f,
                "{} changed while verifying its WKD certificate",
                path.display()
            ),
            Self::SourceKeyTooLarge { path, limit } => {
                write!(f, "WKD source key {} exceeds {limit} bytes", path.display())
            }
            Self::EmptyCertificate { path } => write!(
                f,
                "WKD produced an empty certificate for {}",
                path.display()
            ),
            Self::CertificateTooLarge { path, limit } => write!(
                f,
                "WKD certificate for {} exceeds {limit} bytes",
                path.display()
            ),
            Self::ReconcileTimedOut { domain, budget } => {
                write!(
                    f,
                    "WKD reconciliation for {domain} exceeded {} seconds",
                    budget.as_secs()
                )
            }
            Self::VerifyKeyTimedOut { path, budget } => write!(
                f,
                "WKD key verification for {} exceeded {} seconds",
                path.display(),
                budget.as_secs()
            ),
            Self::VhostMissing { domain, path } => write!(
                f,
                "WKD for {domain} is off because its vhost {} is missing",
                path.display()
            ),
            Self::VhostNotServing { domain, path } => write!(
                f,
                "WKD for {domain} is off because {} does not listen on the loopback",
                path.display()
            ),
            Self::ResolverFailed {
                domain,
                name,
                record_type,
                source,
            } => write!(
                f,
                "WKD for {domain} is off because the {record_type} lookup for {name} \
                 did not run: {source}"
            ),
            Self::ResolverRefused {
                domain,
                name,
                record_type,
                stderr,
            } => write!(
                f,
                "WKD for {domain} is off because the {record_type} lookup for {name} \
                 failed: {stderr}"
            ),
            Self::AdvancedNameResolves {
                domain,
                name,
                record_type,
            } => write!(
                f,
                "WKD for {domain} is off because {name} has an {record_type} record"
            ),
            Self::RefreshStateUnreadable { username, source } => write!(
                f,
                "the accepted WKD refresh for {username} cannot be read: {source}"
            ),
            Self::RefreshStateStale { username } => write!(
                f,
                "the accepted WKD refresh for {username} names a key or mailbox instance that has changed"
            ),
            Self::RefreshAddressUnbound { account, address } => write!(
                f,
                "the accepted WKD refresh for {account} names {address}, which no longer routes to it"
            ),
            Self::RefreshIdentityIneligible { account, address } => write!(
                f,
                "the accepted WKD refresh for {account} has no valid unexpired identity for {address}"
            ),
        }
    }
}

impl std::error::Error for Error {}

impl From<Error> for crate::transitions::Error {
    fn from(error: Error) -> Self {
        Self::Wkd(error)
    }
}
