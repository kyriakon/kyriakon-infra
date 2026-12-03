use std::fmt;
use std::path::PathBuf;
use std::time::Duration;

#[derive(Debug)]
pub enum Error {
    AccountNameMismatch { directory: String, recorded: String },
    AmbiguousRoute { path: PathBuf },
    RouteTableChanged { path: PathBuf },
    SourceKeyChanged { path: PathBuf },
    SourceKeyTooLarge { path: PathBuf, limit: u64 },
    EmptyCertificate { path: PathBuf },
    CertificateTooLarge { path: PathBuf, limit: usize },
    ReconcileTimedOut { budget: Duration },
    VerifyKeyTimedOut { path: PathBuf, budget: Duration },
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
            Self::AmbiguousRoute { path } => {
                write!(
                    f,
                    "the WKD address has no unique target in {}",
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
            Self::ReconcileTimedOut { budget } => {
                write!(
                    f,
                    "WKD reconciliation exceeded {} seconds",
                    budget.as_secs()
                )
            }
            Self::VerifyKeyTimedOut { path, budget } => write!(
                f,
                "WKD key verification for {} exceeded {} seconds",
                path.display(),
                budget.as_secs()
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
