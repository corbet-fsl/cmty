//! Policy key rotation is reconciled into the same native account worker under the held Policy.
use super::*;
use cmty::cgts::cblc::accounting_ledger::AdmissionKeyState;
use std::sync::atomic::{AtomicUsize, Ordering};

/// A rotation-capable native owner bootstrapped from the actual Policy ring.
async fn rotating_member() -> (Fixture<cmty::storage::LibsqlStorage>, AccountingDelegation) {
    let mut f = fixture(EXPIRY, EXPIRY).await;
    let trust = publish_original_balance(&f).await;
    let Outcome::Issued(issued) = issue_account(&mut f, DEVICES[0]).await.unwrap() else {
        panic!("actual passport admission and Policy grant")
    };
    let value = delegation(issued.account.unwrap());
    let read = f.clock.clone();
    let keys = AdmissionKeyState {
        revision: 0,
        policy_keys: trust.policy_keys.clone(),
    };
    let (service, publisher) = tokio::task::spawn_blocking(move || {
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
        let ledger = AccountLedger::with_store_and_admission_keys(
            store.clone(),
            trust,
            ledger_policy(),
            native::verifier(),
            operator.clone(),
            keys,
        )
        .unwrap();
        let live = |read: Clock| -> LiveClock {
            Box::new(move || clbs::Clock::now(&read).unwrap() as u64)
        };
        let service = AccountService::new(ledger, live(read.clone()), 1024 * 1024).unwrap();
        let publisher = EnrollmentService::new(
            EnrollmentStore::new(store, config).unwrap(),
            operator,
            live(read),
        )
        .unwrap();
        (service, publisher)
    })
    .await
    .unwrap();
    f.engine = f
        .engine
        .with_native_account_enrollment(service, publisher)
        .await
        .unwrap();
    (f, value)
}

fn live(read: Clock) -> impl Fn() -> u64 + Send + Sync {
    move || clbs::Clock::now(&read).unwrap() as u64
}

/// A host clock that reads `EXPIRY`, the exclusive end of every authority bound, at one sample.
fn clock_at_expiry_on(read: Clock, jump: usize) -> impl Fn() -> u64 + Send + Sync {
    let samples = AtomicUsize::new(0);
    move || {
        if samples.fetch_add(1, Ordering::SeqCst) + 1 == jump {
            EXPIRY
        } else {
            clbs::Clock::now(&read).unwrap() as u64
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_actual_policy_ring_and_its_rotations_are_installed_into_the_native_owner() {
    let (f, _value) = rotating_member().await;
    let installed = f
        .engine
        .reconcile_account_admission_keys(live(f.clock.clone()))
        .await
        .unwrap();
    assert_eq!(installed.revision, 0);
    f.engine
        .policy()
        .lock()
        .await
        .rotate(csgn::SecretKey::from_seed(&mut [77; 32]), NOW)
        .await
        .unwrap();
    let rotated = f
        .engine
        .reconcile_account_admission_keys(live(f.clock.clone()))
        .await
        .unwrap();
    assert_eq!(rotated.revision, 1);
    assert_ne!(
        rotated.policy_keys.to_cbor(),
        installed.policy_keys.to_cbor()
    );
    assert_eq!(
        rotated.policy_keys.to_cbor(),
        f.engine.policy().lock().await.key_ring().unwrap().to_cbor()
    );
    // Reconciling an installed ring again is idempotent.
    let again = f
        .engine
        .reconcile_account_admission_keys(live(f.clock.clone()))
        .await
        .unwrap();
    assert_eq!(again, rotated);
    f.engine
        .account_shutdown()
        .unwrap()
        .shutdown()
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_host_clock_at_the_authority_bounds_refuses_every_reconciliation_step() {
    let (f, _value) = rotating_member().await;
    // Samples 1 and 2 bracket the revocation flush and 3 the Policy lock; 4 and 5 sit inside
    // the held window around the native work and 6 is the final decision second.
    let expected = [
        Error::Time,
        Error::Time,
        Error::Policy,
        Error::Reconcile,
        Error::Reconcile,
        Error::Reconcile,
    ];
    for (index, error) in expected.into_iter().enumerate() {
        let result = f
            .engine
            .reconcile_account_admission_keys(clock_at_expiry_on(f.clock.clone(), index + 1))
            .await;
        assert_eq!(result.err(), Some(error), "sample {}", index + 1);
    }
    // No failed attempt left the native owner unusable.
    assert!(
        f.engine
            .reconcile_account_admission_keys(live(f.clock.clone()))
            .await
            .is_ok()
    );
    f.engine
        .account_shutdown()
        .unwrap()
        .shutdown()
        .await
        .unwrap();
}
