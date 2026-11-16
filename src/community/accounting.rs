//! Original accounting composition under current Policy and member authority.
use super::*;
use cgts::{AccountServiceRequest, AccountServiceResponse};
mod authority;
mod enrollment;
mod publication;
mod settlement;
pub use authority::AccountSession;
mod lifecycle;
mod pin_change;
mod succession;
pub use pin_change::PinChange;

/// Admission requesting Policy's original account grant for one already
/// authorized device. Global cohort metadata always comes from Community.
pub struct AccountAdmission<'a> {
    /// The same authenticated membership and gate inputs as normal admission.
    pub membership: Admission<'a>,
    /// One current device key; Policy refuses keys outside member authority.
    pub device: [u8; 32],
}

/// Common object returned only after the actual Policy/Beacon publication.
/// Host data; no serialized verifier verdict or member authority is exposed.
pub struct AccountPublication {
    /// Original native epoch descriptor and one common encrypted object.
    pub record: cgts::cblc::accounting_ledger::record_epoch::RecordEpochPublication,
    /// The exact refreshed signed original publication feed.
    pub feed: std::sync::Arc<cplc::cbcn::Feed>,
}

impl<S, M, L, C, G, A, R, P, K> Community<S, M, L, C, G, A, R, P, K>
where
    S: Storage,
    M: cmbr::Storage + Send + Sync + 'static,
    L: clbs::Verifier + Send + Sync + 'static,
    C: clbs::Clock + Send + Sync + 'static,
    G: cgts::Storage,
    A: cgts::LegalVeto,
    R: crbk::Storage,
    P: cplc::Storage,
    K: csgn::Store,
{
    /// Install the original single Balance service with its trusted live
    /// service clock, never a frozen request timestamp.
    pub async fn with_account_service<V, Clock>(
        mut self,
        service: cgts::cblc::accounting_service::AccountService<V, Clock>,
    ) -> Result<Self>
    where
        V: cgts::cblc::accounting::AccountProofVerifier + Send + 'static,
        Clock: Fn() -> u64 + Send + 'static,
    {
        self.gates =
            self.gates
                .with_account_service(service)
                .await
                .map_err(|error| match error {
                    cgts::Error::Scope => Error::Scope,
                    cgts::Error::Storage => Error::Storage,
                    _ => Error::Gate,
                })?;
        Ok(self)
    }

    /// Install the actual native service with its same proof cancellation and
    /// join owner. The host retains `account_shutdown` outside Community locks.
    pub async fn with_native_account_service<Clock>(
        mut self,
        service: cgts::cblc::accounting_service::AccountService<
            cgts::cblc::accounting_service::NativeAccountVerifier,
            Clock,
        >,
    ) -> Result<Self>
    where
        Clock: Fn() -> u64 + Send + 'static,
    {
        self.gates = self
            .gates
            .with_native_account_service(service)
            .await
            .map_err(|error| match error {
                cgts::Error::Scope => Error::Scope,
                cgts::Error::Storage => Error::Storage,
                _ => Error::Gate,
            })?;
        Ok(self)
    }

    /// Host-only teardown handle; retain before handling requests and use it
    /// without acquiring a Community, Policy or member lock during shutdown.
    pub fn account_shutdown(&self) -> Result<cgts::AccountShutdown> {
        self.gates.account_shutdown().map_err(|error| match error {
            cgts::Error::Disabled => Error::AccountUnavailable,
            _ => Error::Storage,
        })
    }

    /// Forward to the one configured Gatekeeping account service using current
    /// member authority, independently of every identity in the request body.
    /// The Balance service retains the live clock used during proof verification.
    pub async fn account(
        &self,
        auth: std::sync::Arc<ckyh::Authentication>,
        request: AccountServiceRequest,
        now: u64,
        session: std::sync::Arc<dyn AccountSession>,
    ) -> Result<AccountServiceResponse>
    where
        R: Send + 'static,
        P: Send + 'static,
        K: Send + 'static,
    {
        let (grant, kind) = match &request {
            AccountServiceRequest::Status { grant, .. }
            | AccountServiceRequest::Obligations { grant, .. } => (grant, AccountKind::Read),
            AccountServiceRequest::Apply { grant, .. }
            | AccountServiceRequest::RegisterRecordRecipient { grant, .. }
            | AccountServiceRequest::IssueSettlementPass { grant, .. } => {
                (grant, AccountKind::Write)
            }
            AccountServiceRequest::ApplyExtended { grant, .. } => (grant, AccountKind::Extended),
            // Anonymous routes bind no member; they never arrive on a member session.
            AccountServiceRequest::StageSettlement { .. }
            | AccountServiceRequest::PostObligation { .. }
            | AccountServiceRequest::CheckVoucherEpoch { .. } => {
                return Err(Error::Gate);
            }
        };
        let prepared = self
            .prepare_account_member(auth, grant, now, session, false)
            .await?;
        let context = cgts::Context {
            snapshot: &prepared.settings,
            subject: &prepared.subject,
            action: "community.account",
            now: now as i64,
        };
        self.gates
            .account_authorized(context, prepared.pseudonym, request, prepared.authority)
            .await
            .map_err(|error| account_error(kind, error))
    }

    /// Publish the configured original epoch on the same native account owner,
    /// then sign its exact actual material through Policy and Beacon. Only a
    /// trusted application-selected catalogue key and live host clock enter.
    pub async fn publish_account_record(
        &self,
        period_key: &str,
        clock: impl Fn() -> u64 + Send + Sync,
    ) -> Result<AccountPublication>
    where
        R: Send + 'static,
        P: Send + 'static,
        K: Send + 'static,
    {
        let (record, feed) = self
            .publish_account(period_key, clock, PublicationKind::Record)
            .await?;
        Ok(AccountPublication {
            record: record.ok_or(Error::Reconcile)?,
            feed,
        })
    }

    /// Publish actual native bootstrap material through Policy/Beacon. An absent
    /// record epoch remains absent; this cannot authorize mandatory Forum G2.
    pub async fn publish_account_material(
        &self,
        period_key: &str,
        clock: impl Fn() -> u64 + Send + Sync,
    ) -> Result<std::sync::Arc<cplc::cbcn::Feed>>
    where
        R: Send + 'static,
        P: Send + 'static,
        K: Send + 'static,
    {
        let (_, feed) = self
            .publish_account(period_key, clock, PublicationKind::Material)
            .await?;
        Ok(feed)
    }

    async fn publish_account(
        &self,
        period_key: &str,
        clock: impl Fn() -> u64 + Send + Sync,
        kind: PublicationKind,
    ) -> Result<(
        Option<cgts::cblc::accounting_ledger::record_epoch::RecordEpochPublication>,
        std::sync::Arc<cplc::cbcn::Feed>,
    )>
    where
        R: Send + 'static,
        P: Send + 'static,
        K: Send + 'static,
    {
        let mut floor = 0;
        let now = host_time(&clock, &mut floor)?;
        self.flush_revocations(now).await?;
        host_time(&clock, &mut floor)?;
        let policy = self.policy.clone().lock_owned().await;
        let now = host_time(&clock, &mut floor)?;
        let snapshot = self.snapshot_locked(&policy, now).await?;
        let now = host_time(&clock, &mut floor)?;
        let period = policy
            .record_epoch_settings(period_key, now)
            .await
            .map_err(policy_error)?;
        let now = host_time(&clock, &mut floor)?;
        let version = policy.balance_version(now).await.map_err(policy_error)?;
        let now = host_time(&clock, &mut floor)?;
        ensure_unchanged(&snapshot, &self.snapshot_locked(&policy, now).await?)?;
        host_time(&clock, &mut floor)?;
        let (response, policy) = self
            .gates
            .account_host(
                match kind {
                    PublicationKind::Record => cgts::HostRequest::PublishRecord {
                        revision: version.revision,
                        policy_epoch: version.epoch,
                        period_seconds: period.period_seconds,
                    },
                    PublicationKind::Material => cgts::HostRequest::VerifierMaterial {
                        revision: version.revision,
                        policy_epoch: version.epoch,
                    },
                },
                policy,
            )
            .await
            .map_err(host_error)?;
        let (publication, material) = match (kind, response) {
            (
                PublicationKind::Record,
                cgts::HostResponse::Record {
                    publication,
                    material,
                },
            ) => (Some(publication), material),
            (PublicationKind::Material, cgts::HostResponse::VerifierMaterial(material)) => {
                (None, material)
            }
            _ => return Err(Error::Reconcile),
        };
        self.complete_account_publication(
            publication::PublicationState {
                policy,
                snapshot,
                period_key: period_key.to_owned(),
                period_seconds: period.period_seconds,
                version,
                floor,
                remembered: Some(kind),
            },
            (publication, material),
            &clock,
        )
        .await
    }

    /// Perform the same real admission and also project Policy's signed account
    /// grant from its current credential decision. No detached issuer or caller
    /// supplied global cohort is accepted. The configured Balance publication
    /// and selected device must be current, or no credential/grant is returned.
    pub async fn finish_account_with<T: RngCore + CryptoRng>(
        &self,
        rng: &mut T,
        challenge: &Challenge,
        presentation: &Presentation,
        admission: AccountAdmission<'_>,
        now: u64,
        checks: impl AsyncFnOnce(
            &cgts::Gatekeeper<G, A>,
            cgts::Context<'_>,
        ) -> cgts::Result<Vec<cgts::CheckedGate>>,
    ) -> Result<Outcome> {
        self.finish_selected(
            rng,
            challenge,
            presentation,
            (admission.membership, Some(admission.device)),
            now,
            checks,
        )
        .await
    }
}

#[derive(Clone, Copy)]
enum PublicationKind {
    Record,
    Material,
}

mod balance_memory;
pub(super) use balance_memory::BalanceMemory;

fn host_time(clock: &impl Fn() -> u64, floor: &mut u64) -> Result<u64> {
    let now = clock();
    check_time(now)?;
    if now < *floor {
        return Err(Error::Time);
    }
    *floor = now;
    Ok(now)
}
/// What a member account request does with the ledger, which decides when its
/// failures are certain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AccountKind {
    /// Status, Obligations: read-only; nothing is ever written.
    Read,
    /// Apply, RegisterRecordRecipient, IssueSettlementPass: the commit is the last
    /// fallible step.
    Write,
    /// ApplyExtended: certifies after its commit.
    Extended,
}

/// A member account operation's failure. A refusal is certain (Gate) only where it
/// provably arises before any commit and is not transient: the ledger checks the
/// request window before it commits (AccountExpired). Storage, verifier
/// infrastructure and the clock fence could not check (Reconcile). A read writes
/// nothing, so each of its ledger refusals is certain. A write commits last, so its
/// refusals are certain too, except Replay, which may follow the member's own
/// committed request. ApplyExtended certifies after its commit, so each of its
/// ledger refusals may follow a commit (Reconcile).
fn account_error(kind: AccountKind, error: cgts::Error) -> Error {
    use cgts::cblc::Error as Ledger;
    match error {
        cgts::Error::Disabled => Error::AccountUnavailable,
        cgts::Error::Account(Ledger::Expired) => Error::AccountExpired,
        cgts::Error::Storage
        | cgts::Error::Account(Ledger::Storage | Ledger::CryptoProvider | Ledger::ClockRollback) => {
            Error::Reconcile
        }
        cgts::Error::Account(Ledger::Replay) if kind == AccountKind::Read => Error::Gate,
        cgts::Error::Account(
            Ledger::Admission
            | Ledger::Signature
            | Ledger::InvalidInput
            | Ledger::PolicyMismatch
            | Ledger::Capacity
            | Ledger::NoAllowance
            | Ledger::UnsupportedCapability,
        ) if kind != AccountKind::Extended => Error::Gate,
        cgts::Error::Account(_) => Error::Reconcile,
        _ => Error::Gate,
    }
}

fn host_error(error: cgts::Error) -> Error {
    match error {
        cgts::Error::Disabled => Error::AccountUnavailable,
        _ => Error::Reconcile,
    }
}

/// An enrollment's failure. The ledger verifies the delegation, its window and an
/// already bound member's earlier content before its transaction writes anything,
/// so those refusals are certain; any other failure may hide a committed binding.
fn enroll_error(error: cgts::Error) -> Error {
    match error {
        cgts::Error::Disabled => Error::AccountUnavailable,
        cgts::Error::Account(cgts::cblc::Error::Expired) => Error::AccountExpired,
        cgts::Error::Account(cgts::cblc::Error::Admission | cgts::cblc::Error::Replay) => {
            Error::Gate
        }
        _ => Error::Reconcile,
    }
}

#[cfg(test)]
mod account_error_tests {
    use super::*;

    #[test]
    fn an_enrollment_refused_before_any_write_is_certain() {
        // A delegation that fails verification, and different content for a bound
        // member, are refused before the ledger writes anything.
        for refused in [cgts::cblc::Error::Admission, cgts::cblc::Error::Replay] {
            assert_eq!(enroll_error(cgts::Error::Account(refused)), Error::Gate);
        }
        assert_eq!(
            enroll_error(cgts::Error::Account(cgts::cblc::Error::Expired)),
            Error::AccountExpired
        );
        assert_eq!(
            enroll_error(cgts::Error::Disabled),
            Error::AccountUnavailable
        );
        // Everything else may hide a committed binding.
        for uncertain in [
            cgts::Error::Storage,
            cgts::Error::Account(cgts::cblc::Error::Storage),
            cgts::Error::Refused,
        ] {
            assert_eq!(enroll_error(uncertain), Error::Reconcile);
        }
    }

    #[test]
    fn a_host_failure_is_uncertain_unless_the_service_is_absent() {
        assert_eq!(host_error(cgts::Error::Disabled), Error::AccountUnavailable);
        for uncertain in [
            cgts::Error::Storage,
            cgts::Error::Account(cgts::cblc::Error::Admission),
        ] {
            assert_eq!(host_error(uncertain), Error::Reconcile);
        }
    }

    /// One row per cell of the ruling's table (ACCOUNT-ERROR-RULING): a member request's
    /// failure is a certain refusal (Gate) only where it provably arises before any commit
    /// and is not transient; everything else stays Reconcile.
    #[test]
    fn an_account_failure_is_certain_only_before_any_commit_per_request_kind() {
        use AccountKind::{Extended, Read, Write};
        use cgts::cblc::Error as Ledger;
        let definite = [
            Ledger::Admission,
            Ledger::Signature,
            Ledger::InvalidInput,
            Ledger::PolicyMismatch,
            Ledger::Capacity,
            Ledger::NoAllowance,
            Ledger::UnsupportedCapability,
        ];
        for kind in [Read, Write, Extended] {
            assert_eq!(
                account_error(kind, cgts::Error::Disabled),
                Error::AccountUnavailable,
                "{kind:?}"
            );
            assert_eq!(
                account_error(kind, cgts::Error::Account(Ledger::Expired)),
                Error::AccountExpired,
                "{kind:?}"
            );
            for uncertain in [
                cgts::Error::Storage,
                cgts::Error::Account(Ledger::Storage),
                cgts::Error::Account(Ledger::CryptoProvider),
                cgts::Error::Account(Ledger::ClockRollback),
            ] {
                assert_eq!(account_error(kind, uncertain), Error::Reconcile, "{kind:?}");
            }
            // Any other gate error keeps its refusal.
            assert_eq!(
                account_error(kind, cgts::Error::Refused),
                Error::Gate,
                "{kind:?}"
            );
        }
        // Read-only requests write nothing: every ledger refusal is certain, Replay included.
        for refused in definite.iter().cloned().chain([Ledger::Replay]) {
            assert_eq!(
                account_error(Read, cgts::Error::Account(refused.clone())),
                Error::Gate,
                "{refused:?}"
            );
        }
        // Writes commit last: their refusals are certain, but a Replay may follow the
        // member's own committed request.
        for refused in definite.iter() {
            assert_eq!(
                account_error(Write, cgts::Error::Account(refused.clone())),
                Error::Gate,
                "{refused:?}"
            );
        }
        assert_eq!(
            account_error(Write, cgts::Error::Account(Ledger::Replay)),
            Error::Reconcile
        );
        // ApplyExtended certifies after its commit: every ledger refusal may follow one.
        for uncertain in definite.iter().cloned().chain([Ledger::Replay]) {
            assert_eq!(
                account_error(Extended, cgts::Error::Account(uncertain.clone())),
                Error::Reconcile,
                "{uncertain:?}"
            );
        }
    }
}
