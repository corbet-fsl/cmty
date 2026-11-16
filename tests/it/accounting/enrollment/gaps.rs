//! Branch coverage of the enrollment owner, the publisher's commit decision and
//! the waiting-period tuning completion, through the real native owner.
use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

/// A clock reading `NOW` for the first `calls` samples and `then` afterwards.
fn stepped(calls: usize, then: u64) -> impl Fn() -> u64 + Send + Sync + 'static {
    let seen = AtomicUsize::new(0);
    move || {
        if seen.fetch_add(1, Ordering::SeqCst) < calls {
            NOW
        } else {
            then
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn waiting_period_tuning_commits_and_a_stale_revision_requires_reconciliation() {
    let (f, _) = member().await;
    let tuning = f
        .engine
        .tune_account_waiting_period(0, 1500, || NOW)
        .await
        .unwrap();
    assert_eq!((tuning.revision, tuning.seconds), (1, 1500));
    // The owner revision moved on; the same request is refused, not retried.
    assert!(matches!(
        f.engine.tune_account_waiting_period(0, 1600, || NOW).await,
        Err(Error::Reconcile)
    ));
    f.engine
        .account_shutdown()
        .unwrap()
        .shutdown()
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn waiting_period_tuning_reached_after_the_snapshot_deadline_requires_reconciliation() {
    let (f, _) = member().await;
    // The sixth host sample is the final deadline check after the owner ran.
    assert!(matches!(
        f.engine
            .tune_account_waiting_period(0, 1500, stepped(5, EXPIRY))
            .await,
        Err(Error::Reconcile)
    ));
    f.engine
        .account_shutdown()
        .unwrap()
        .shutdown()
        .await
        .unwrap();
}

/// A member of the combined native owner whose roster entry is already durable.
async fn enrolled() -> Fixture<cmty::storage::LibsqlStorage> {
    let (f, value) = member().await;
    f.engine
        .enroll_account(
            Arc::new(f.auth.authentication.clone()),
            value,
            NOW,
            Arc::new(Session(f.clock.clone())),
        )
        .await
        .unwrap();
    f
}

async fn publishes(f: &Fixture<cmty::storage::LibsqlStorage>) -> Result<EnrollmentPublication> {
    let read = f.clock.clone();
    f.engine
        .publish_account_checkpoint(move || clbs::Clock::now(&read).unwrap() as u64)
        .await
}

async fn finish(f: Fixture<cmty::storage::LibsqlStorage>) {
    f.engine
        .account_shutdown()
        .unwrap()
        .shutdown()
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn publisher_clock_ahead_of_the_ledger_decision_refuses_and_a_fresh_read_publishes() {
    let f = enrolled().await;
    // The ledger decides at NOW; the publisher's trusted clock already read NOW+5.
    assert!(matches!(
        f.engine.publish_account_checkpoint(|| NOW + 5).await,
        Err(Error::Reconcile)
    ));
    assert_eq!(publishes(&f).await.unwrap().delegations.len(), 1);
    finish(f).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn publisher_clock_regressing_at_the_commit_refuses_and_a_fresh_read_publishes() {
    // Five samples capture the Policy; the sixth is the commit's first check and
    // the seventh its second check inside the owner reads.
    for first_regression in [5, 6] {
        let f = enrolled().await;
        assert!(matches!(
            f.engine
                .publish_account_checkpoint(stepped(first_regression, NOW - 1))
                .await,
            Err(Error::Reconcile)
        ));
        assert_eq!(publishes(&f).await.unwrap().delegations.len(), 1);
        finish(f).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn historical_read_rechecks_a_later_second_and_refuses_past_the_snapshot_deadline() {
    let f = Box::pin(enrolled()).await;
    let slot = Box::pin(publishes(&f)).await.unwrap().slot;
    // Five capture samples, then the read's own two samples.
    let steady = Box::pin(f.engine.account_checkpoint(Some(slot), stepped(6, NOW + 1)))
        .await
        .unwrap();
    assert_eq!(steady.unwrap().slot, slot);
    // A later second at the exclusive end of the snapshot is no authority.
    assert!(matches!(
        f.engine
            .account_checkpoint(Some(slot), stepped(6, EXPIRY))
            .await,
        Err(Error::Policy)
    ));
    finish(f).await;
}

/// Everything `services_with` builds, around a verifier that delegates.
struct Delegating(NativeAccountVerifier, Arc<std::sync::atomic::AtomicBool>);
impl Drop for Delegating {
    fn drop(&mut self) {
        // A seam for the install worker: dropping the refused owner panics there.
        if self.1.load(Ordering::SeqCst) {
            panic!("verifier dropped while armed");
        }
    }
}
impl AccountProofVerifier for Delegating {
    fn scope(&self) -> AccountProofScope {
        self.0.scope()
    }
    fn verify(
        &self,
        statement: &AccountStatement,
        proof: &[u8],
    ) -> std::result::Result<(), cmty::cgts::cblc::Error> {
        self.0.verify(statement, proof)
    }
}

async fn delegating_services(
    trust: AdmissionTrust,
    clock: Clock,
    armed: Arc<std::sync::atomic::AtomicBool>,
) -> (
    AccountService<Delegating, LiveClock>,
    EnrollmentService<LiveClock>,
) {
    tokio::task::spawn_blocking(move || {
        let store = MemoryStore::default();
        let operator = SigningKey::from_bytes(&[9; 32]);
        let config = EnrollmentConfig {
            community_id: "example".into(),
            policy_digest: trust.policy_digest.clone(),
            operator_public_key: operator.verifying_key().to_bytes(),
            checkpoint_period_seconds: 1000,
            max_members: 16,
            max_retained_slots: 2,
            max_publication_bytes: 1024 * 1024,
        };
        let ledger = AccountLedger::with_store(
            store.clone(),
            trust,
            ledger_policy(),
            Delegating(native::verifier(), armed),
            operator.clone(),
        )
        .unwrap();
        let (ledger_clock, publisher_clock) = (clock.clone(), clock);
        let service = AccountService::new(
            ledger,
            Box::new(move || clbs::Clock::now(&ledger_clock).unwrap() as u64) as LiveClock,
            1024 * 1024,
        )
        .unwrap();
        let publisher = EnrollmentService::new(
            EnrollmentStore::new(store, config).unwrap(),
            operator,
            Box::new(move || clbs::Clock::now(&publisher_clock).unwrap() as u64) as LiveClock,
        )
        .unwrap();
        (service, publisher)
    })
    .await
    .unwrap()
}

async fn unconfigured() -> (
    Fixture<cmty::storage::LibsqlStorage>,
    AccountingDelegation,
    AdmissionTrust,
) {
    let mut f = fixture(EXPIRY, EXPIRY).await;
    let trust = publish_original_balance(&f).await;
    let Outcome::Issued(issued) = issue_account(&mut f, DEVICES[0]).await.unwrap() else {
        panic!("actual passport admission and Policy grant")
    };
    let value = delegation(issued.account.unwrap());
    (f, value, trust)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_owner_with_a_delegating_verifier_installs_enrolls_and_publishes() {
    let (mut f, value, trust) = unconfigured().await;
    let (service, publisher) =
        delegating_services(trust, f.clock.clone(), Default::default()).await;
    f.engine = f
        .engine
        .with_account_enrollment(service, publisher)
        .await
        .unwrap();
    f.engine
        .enroll_account(
            Arc::new(f.auth.authentication.clone()),
            value,
            NOW,
            Arc::new(Session(f.clock.clone())),
        )
        .await
        .unwrap();
    assert_eq!(publishes(&f).await.unwrap().delegations.len(), 1);
    finish(f).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_owner_is_refused_as_a_gate_failure() {
    let (f, _) = member().await;
    let shutdown = f.engine.account_shutdown().unwrap();
    let (_, _, trust) = unconfigured().await;
    let (service, publisher) =
        delegating_services(trust, f.clock.clone(), Default::default()).await;
    assert!(matches!(
        f.engine.with_account_enrollment(service, publisher).await,
        Err(Error::Gate)
    ));
    shutdown.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_owner_of_another_community_is_refused_as_a_scope_failure() {
    let (f, _value, mut trust) = unconfigured().await;
    trust.community_id = "elsewhere".into();
    let (service, publisher) =
        delegating_services(trust, f.clock.clone(), Default::default()).await;
    assert!(matches!(
        f.engine.with_account_enrollment(service, publisher).await,
        Err(Error::Scope)
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_install_worker_that_dies_while_refusing_an_owner_is_a_storage_failure() {
    let (f, _value, mut trust) = unconfigured().await;
    trust.community_id = "elsewhere".into();
    let armed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (service, publisher) = delegating_services(trust, f.clock.clone(), armed.clone()).await;
    // Refusing the foreign owner drops it on the blocking install worker, which
    // then panics; the caller learns only that the installation failed.
    armed.store(true, Ordering::SeqCst);
    let result = f.engine.with_account_enrollment(service, publisher).await;
    armed.store(false, Ordering::SeqCst);
    assert!(matches!(result, Err(Error::Storage)));
}
