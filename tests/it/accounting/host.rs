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
