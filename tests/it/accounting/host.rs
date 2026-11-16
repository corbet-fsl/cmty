//! Host-owned account publication and installation boundaries of the combined owner.
use super::settlement::{PERIOD_KEY, QUOTA_KEY, clock, fixture, issuer};
use super::*;
use cmty::cgts::cblc::storage::MemoryStore;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn installed_owner_publishes_material_and_refuses_a_backwards_host_clock() {
    let f = fixture().await;
    let shutdown = f.host.account_shutdown().unwrap();
    let (config, issuer) = issuer();
    f.host
        .reconcile_account_settlement(
            PERIOD_KEY,
            QUOTA_KEY,
            config,
            issuer,
            "host-incarnation".into(),
            clock(f.clock.clone()),
        )
        .await
        .unwrap();
    let feed = f
        .host
        .publish_account_material(PERIOD_KEY, {
            let live = clock(f.clock.clone());
            move || live()
        })
        .await
        .unwrap();
    assert!(feed.balance.is_some());
    // The host clock may never run backwards between two reads of one publication.
    let ticks = std::sync::atomic::AtomicU64::new(0);
    let backwards = move || {
        if ticks.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
            200
        } else {
            100
        }
    };
    assert!(matches!(
        f.host.publish_account_material(PERIOD_KEY, backwards).await,
        Err(Error::Time)
    ));
    shutdown.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn record_publication_without_a_record_epoch_is_an_uncertain_host_failure() {
    let f = fixture().await;
    let shutdown = f.host.account_shutdown().unwrap();
    let (config, issuer) = issuer();
    f.host
        .reconcile_account_settlement(
            PERIOD_KEY,
            QUOTA_KEY,
            config,
            issuer,
            "host-incarnation".into(),
            clock(f.clock.clone()),
        )
        .await
        .unwrap();
    let result = f
        .host
        .publish_account_record(PERIOD_KEY, {
            let live = clock(f.clock.clone());
            move || live()
        })
        .await;
    // The bootstrap owner holds no Record epoch frontier to publish.
    assert!(matches!(result, Err(Error::Reconcile)));
    shutdown.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn shutdown_handle_is_unavailable_without_an_account_owner() {
    let f = fixture_plain().await;
    assert!(matches!(
        f.engine.account_shutdown(),
        Err(Error::AccountUnavailable)
    ));
}

async fn fixture_plain() -> Fixture<cmty::storage::LibsqlStorage> {
    crate::support::fixture(EXPIRY, EXPIRY).await
}

type Live = Box<dyn Fn() -> u64 + Send>;

/// A trusted service clock whose owner panics when dropped while armed: the
/// test seam that makes a refused install's blocking cleanup really fail.
struct Bomb(Arc<std::sync::atomic::AtomicBool>);
impl Drop for Bomb {
    fn drop(&mut self) {
        if self.0.load(std::sync::atomic::Ordering::SeqCst) {
            panic!("service dropped while armed");
        }
    }
}

async fn service_for(
    community: &str,
    mut trust: AdmissionTrust,
    clock: Live,
) -> AccountService<NativeAccountVerifier, Live> {
    trust.community_id = community.into();
    tokio::task::spawn_blocking(move || {
        let ledger = AccountLedger::with_store(
            MemoryStore::default(),
            trust,
            ledger_policy(),
            super::enrollment::native::verifier(),
            SigningKey::from_bytes(&[9; 32]),
        )
        .unwrap();
        AccountService::new(ledger, clock, 1024 * 1024).unwrap()
    })
    .await
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn foreign_community_service_is_refused_by_both_installers() {
    let f = crate::support::fixture(EXPIRY, EXPIRY).await;
    let trust = publish_original_balance(&f).await;
    let foreign = service_for("another", trust.clone(), Box::new(|| NOW)).await;
    assert!(matches!(
        f.engine.with_account_service(foreign).await,
        Err(Error::Scope)
    ));
    let f = crate::support::fixture(EXPIRY, EXPIRY).await;
    let foreign = service_for("another", trust, Box::new(|| NOW)).await;
    assert!(matches!(
        f.engine.with_native_account_service(foreign).await,
        Err(Error::Scope)
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_service_is_refused_as_a_gate_failure() {
    let f = crate::support::fixture(EXPIRY, EXPIRY).await;
    let trust = publish_original_balance(&f).await;
    let first = service_for("example", trust.clone(), Box::new(|| NOW)).await;
    let engine = f.engine.with_account_service(first).await.ok().unwrap();
    let second = service_for("example", trust.clone(), Box::new(|| NOW)).await;
    assert!(matches!(
        engine.with_account_service(second).await,
        Err(Error::Gate)
    ));
    let f = crate::support::fixture(EXPIRY, EXPIRY).await;
    let first = service_for("example", trust.clone(), Box::new(|| NOW)).await;
    let engine = f
        .engine
        .with_native_account_service(first)
        .await
        .ok()
        .unwrap();
    let second = service_for("example", trust, Box::new(|| NOW)).await;
    assert!(matches!(
        engine.with_native_account_service(second).await,
        Err(Error::Gate)
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_service_cleanup_is_a_storage_failure() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let f = crate::support::fixture(EXPIRY, EXPIRY).await;
    let trust = publish_original_balance(&f).await;
    let armed = Arc::new(AtomicBool::new(false));
    let bomb = Bomb(armed.clone());
    let service = service_for(
        "another",
        trust.clone(),
        Box::new(move || {
            let _held = &bomb;
            NOW
        }),
    )
    .await;
    armed.store(true, Ordering::SeqCst);
    assert!(matches!(
        f.engine.with_account_service(service).await,
        Err(Error::Storage)
    ));
    let f = crate::support::fixture(EXPIRY, EXPIRY).await;
    let bomb = Bomb(armed.clone());
    armed.store(false, Ordering::SeqCst);
    let service = service_for(
        "another",
        trust,
        Box::new(move || {
            let _held = &bomb;
            NOW
        }),
    )
    .await;
    armed.store(true, Ordering::SeqCst);
    assert!(matches!(
        f.engine.with_native_account_service(service).await,
        Err(Error::Storage)
    ));
    armed.store(false, Ordering::SeqCst);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn anonymous_routes_never_arrive_on_a_member_session() {
    let f = crate::support::fixture(EXPIRY, EXPIRY).await;
    let zero = vec![0; 32];
    let request: AccountServiceRequest = serde_json::from_value(serde_json::json!({
        "action": "checkVoucherEpoch",
        "presentation": {
            "epoch": {
                "purpose": "cblc.record-epoch.v3", "community": zero, "policyEpoch": 1,
                "epoch": 1, "startsAt": 1, "expiresAt": 2, "root": zero, "issuerKey": zero,
                "proofScope": {"circuitDigest": zero, "verifyingKeyDigest": zero},
                "leafCount": 1, "downloadDigest": zero, "downloadBytes": 1
            },
            "blindedLeaf": vec![1; 32],
            "certificate": vec![0; 64],
            "purpose": {"kind": "post", "tag": vec![1; 32]},
            "now": 1,
            "binding": vec![1; 32]
        },
        "proof": "00",
        "expected_binding": vec![1; 32]
    }))
    .unwrap();
    let session: Arc<dyn AccountSession> = Arc::new(Session(f.clock.clone()));
    assert!(matches!(
        f.engine
            .account(
                Arc::new(f.auth.authentication.clone()),
                request,
                NOW,
                session
            )
            .await,
        Err(Error::Gate)
    ));
}

mod pin_change {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn sealed(f: &Fixture<cmty::storage::LibsqlStorage>, field: &str, value: &[u8]) -> cmbr::PinV2 {
        cmbr::PinV2::seal(
            &cpns::FingerprintContext {
                community: "example",
                member: &f.passport.pseudonym(&scope()).to_hex(),
                field,
            },
            value,
            &cpns::Salt::from_bytes(vec![11; 32]).unwrap(),
        )
    }

    async fn current(f: &Fixture<cmty::storage::LibsqlStorage>) -> cmbr::Pin {
        f.engine
            .membership()
            .get_pin(&f.auth.authentication, "restricted-field")
            .await
            .unwrap()
            .unwrap()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn session_deadline_unknown_field_and_wrong_expectation_refuse_before_any_spend() {
        let f = crate::support::fixture(EXPIRY, EXPIRY).await;
        let expected = current(&f).await;
        let replacement = sealed(&f, "restricted-field", b"false");
        let change = |field, expected| PinChange {
            field,
            expected,
            replacement: &replacement,
            evidence: b"x",
        };
        // The live session already ended.
        assert!(matches!(
            f.engine
                .change_pin(
                    &f.auth.authentication,
                    change("restricted-field", expected),
                    NOW,
                    || NOW
                )
                .await,
            Err(Error::Time)
        ));
        // A field the Policy schema does not name is refused.
        assert!(matches!(
            f.engine
                .change_pin(
                    &f.auth.authentication,
                    change("no-such-field", expected),
                    NOW + 100,
                    || NOW
                )
                .await,
            Err(Error::Policy)
        ));
        // A host clock that runs backwards is refused.
        let ticks = AtomicU64::new(0);
        assert!(matches!(
            f.engine
                .change_pin(
                    &f.auth.authentication,
                    change("restricted-field", expected),
                    NOW + 100,
                    move || {
                        if ticks.fetch_add(1, Ordering::SeqCst) == 0 {
                            NOW
                        } else {
                            NOW - 1
                        }
                    }
                )
                .await,
            Err(Error::Time)
        ));
        // A session that ends between two reads of the host clock, at each read after
        // the schema check (before the membership prepares, and after it).
        for reads_before_end in [3, 4] {
            let ticks = AtomicU64::new(0);
            assert!(matches!(
                f.engine
                    .change_pin(
                        &f.auth.authentication,
                        change("restricted-field", expected),
                        NOW + 5,
                        move || {
                            if ticks.fetch_add(1, Ordering::SeqCst) < reads_before_end {
                                NOW
                            } else {
                                NOW + 5
                            }
                        }
                    )
                    .await,
                Err(Error::Time)
            ));
        }
        // A replacement sealed for another field is refused by the membership.
        let foreign = sealed(&f, "another-field", b"false");
        assert!(matches!(
            f.engine
                .change_pin(
                    &f.auth.authentication,
                    PinChange {
                        field: "restricted-field",
                        expected,
                        replacement: &foreign,
                        evidence: b"x",
                    },
                    NOW + 100,
                    || NOW
                )
                .await,
            Err(Error::Membership)
        ));
        // Empty evidence is no original request.
        let huge: Vec<u8> = Vec::new();
        assert!(matches!(
            f.engine
                .change_pin(
                    &f.auth.authentication,
                    PinChange {
                        field: "restricted-field",
                        expected,
                        replacement: &replacement,
                        evidence: &huge,
                    },
                    NOW + 100,
                    || NOW
                )
                .await,
            Err(Error::Membership)
        ));
        // Well-formed evidence reaches the owner boundary: no account owner is installed.
        assert!(matches!(
            f.engine
                .change_pin(
                    &f.auth.authentication,
                    change("restricted-field", expected),
                    NOW + 100,
                    || NOW
                )
                .await,
            Err(Error::AccountUnavailable)
        ));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn publication_refuses_a_policy_that_changed_while_it_was_prepared() {
    use std::sync::atomic::{AtomicU64, Ordering};
    const KEY: &str = "record/window";
    let f = crate::support::fixture(EXPIRY, EXPIRY).await;
    let mut rules = f.rules.clone();
    crbk::RecordEpochSettings::define(&mut rules, KEY).unwrap();
    rules
        .set_community(KEY, Some(serde_json::json!(100)))
        .unwrap();
    let mut policy = f.engine.policy().lock().await;
    policy
        .schedule_rules(
            Some(1),
            crbk::Change {
                rulebook: rules.clone(),
                announced_at: NOW as i64,
                effective_at: (NOW + 1) as i64,
                notice_seconds: 0,
                policy_epoch: 2,
            },
        )
        .await
        .unwrap();
    // A second revision that takes effect later, while the host prepares.
    rules
        .set_community(KEY, Some(serde_json::json!(200)))
        .unwrap();
    policy
        .schedule_rules(
            Some(2),
            crbk::Change {
                rulebook: rules,
                announced_at: NOW as i64,
                effective_at: (NOW + 50) as i64,
                notice_seconds: 0,
                policy_epoch: 3,
            },
        )
        .await
        .unwrap();
    drop(policy);
    let ticks = AtomicU64::new(0);
    let crossing = move || {
        if ticks.fetch_add(1, Ordering::SeqCst) < 5 {
            NOW + 1
        } else {
            NOW + 60
        }
    };
    assert!(matches!(
        f.engine.publish_account_material(KEY, crossing).await,
        Err(Error::Policy)
    ));
}
