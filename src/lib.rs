//! Community admission: passport verification, membership, gates and policy.
//!
//! The service owns authentication, clocks, rate limits, canonical community
//! routing and authenticated policy/key distribution. See `docs/CONTRACT.md`.
#![forbid(unsafe_code)]

// The shared integration fixtures are compiled into library tests under the crate name they use.
#[cfg(test)]
extern crate self as cmty;
// The one shared harness of the library-level owner tests (a single module: the coverage
// totals gate refuses a source file that appears twice).
#[cfg(test)]
#[path = "community/accounting/testkit.rs"]
mod testkit;

pub mod adapters;
mod community;
pub mod storage;
mod types;

pub use community::{
    AccountAdmission, AccountPublication, AccountSession, Admission, Challenge, Community, Config,
    Parts, PasskeyCertificate, PinChange, RootBoardChallenge, RootBoardIssuer, RootBoardSession,
    VerifiedPassport,
};
pub use types::*;
/// Exact protocol types of the composed facades.
pub use {cgts, cmbr, cplc};

/// Redacted integration errors; no upstream request/proof/subject is attached.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A component was bound to another community or an invalid scope.
    #[error("invalid community scope")]
    Scope,
    /// Invalid authoritative time or challenge lifetime.
    #[error("invalid time or lifetime")]
    Time,
    /// Passport, epoch, challenge or replay check failed.
    #[error("passport verification or challenge failed")]
    Passport,
    /// Challenge persistence/capacity failed.
    #[error("challenge storage unavailable")]
    Storage,
    /// The trusted membership facade refused the operation.
    #[error("membership unavailable or changed")]
    Membership,
    /// A gate failed or returned invalid metadata.
    #[error("community gate unavailable or invalid")]
    Gate,
    /// Invalid/expired policy or policy changed during this attempt.
    #[error("policy unavailable or changed")]
    Policy,
    /// No original account service was configured for this community.
    #[error("account service unavailable")]
    AccountUnavailable,
    /// An account effect may be unknown; reconcile through original Status.
    #[error("account outcome requires reconciliation")]
    Reconcile,
    /// The Balance owner refused the account request before commitment because
    /// its signed window had elapsed: nothing was written, so the device may
    /// prepare a fresh request. Never an uncertain outcome.
    #[error("account request window elapsed")]
    AccountExpired,
    /// Signing failed or returned inconsistent authenticated claims.
    #[error("credential signing failed")]
    Signing,
}

impl From<cpsd::Error> for Error {
    fn from(error: cpsd::Error) -> Self {
        match error {
            cpsd::Error::Storage | cpsd::Error::StorageCapacity => Self::Storage,
            _ => Self::Passport,
        }
    }
}

/// Result with a redacted community error.
pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpsd_storage_errors_map_to_storage() {
        assert_eq!(Error::from(cpsd::Error::Storage), Error::Storage);
        assert_eq!(Error::from(cpsd::Error::StorageCapacity), Error::Storage);
    }

    #[test]
    fn cpsd_other_errors_map_to_passport() {
        assert_eq!(Error::from(cpsd::Error::InvalidProof), Error::Passport);
        assert_eq!(Error::from(cpsd::Error::InvalidTimestamp), Error::Passport);
        assert_eq!(Error::from(cpsd::Error::PassportExpired), Error::Passport);
    }
}
