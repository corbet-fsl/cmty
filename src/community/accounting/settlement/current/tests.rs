//! The daily owner's `CommitAuthority` contract, driven directly on one retained Policy with the
//! real owners. (Not production source: `tests.rs` is outside the measured set.)
#[path = "../../testkit/tests.rs"]
#[allow(clippy::duplicate_mod)]
mod kit;

use super::*;
use cgts::cblc::storage::CommitAuthority;
use kit::support::{self, Clock};
use kit::{EXPIRY, NOW};
use std::sync::atomic::AtomicI64;
use std::sync::{Arc, OnceLock};

const PERIOD_KEY: &str = "record/window";
const QUOTA_KEY: &str = "outcomes/allowance";

type Held = Arc<
    Current<
        crate::adapters::SharedRulebook<crbk::LibsqlStore>,
        cplc::LibsqlStore,
        csgn::LibsqlStore,
    >,
>;

fn public_key() -> &'static Vec<u8> {
    static KEY: OnceLock<Vec<u8>> = OnceLock::new();
    KEY.get_or_init(|| {
        openssl::rsa::Rsa::generate(3072)
            .unwrap()
            .public_key_to_der()
            .unwrap()
    })
}

struct World {
    engine: Community<
        crate::storage::LibsqlStorage,
        cmbr::LibsqlStorage,
        support::Authority,
        Clock,
        cgts::LibsqlStore,
        cgts::LegalGate<cgts::legal_storage::LibsqlStore, support::Authority>,
        crate::adapters::SharedRulebook<crbk::LibsqlStore>,
        cplc::LibsqlStore,
        csgn::LibsqlStore,
    >,
    db: crlt::Db,
    _directory: tempfile::TempDir,
}

async fn world() -> World {
    let directory = tempfile::tempdir().unwrap();
    let db = support::open(
        &format!("file://{}", directory.path().join("daily.db").display()),
        "",
    )
    .await;
    let mut rules = support::rulebook();
    crbk::RecordEpochSettings::define(&mut rules, PERIOD_KEY).unwrap();
    crbk::OutcomeQuotaSettings::define(&mut rules, QUOTA_KEY).unwrap();
    rules
        .set_community(PERIOD_KEY, Some(serde_json::json!(100)))
        .unwrap();
    rules
        .set_community(QUOTA_KEY, Some(serde_json::json!(4)))
        .unwrap();
    let (policy, _) = support::policies_in(&db, rules, "example").await;
    let key = cpsd::IssuerKey::generate(
        &mut <cpsd::rand::rngs::StdRng as cpsd::rand::SeedableRng>::seed_from_u64(1713),
        cpsd::KeyId::new("global").unwrap(),
        vec![cpsd::GateId::new("global-test").unwrap()],
    )
    .unwrap();
    let engine = Community::new(
        crate::storage::LibsqlStorage::new(&db, support::scope(), 8).unwrap(),
        vec![key.public_key().clone()],
        Parts {
            membership: support::members_in(
                &db,
                Clock(Arc::new(AtomicI64::new(NOW as i64))),
                "example",
            ),
            gates: support::gates_in(&db, "example"),
            policy,
        },
        support::config(EXPIRY, EXPIRY),
    )
    .unwrap();
    World {
        engine,
        db,
        _directory: directory,
    }
}

/// The retained state `reconcile_account_settlement` builds before it queues the native call.
async fn held(world: &World) -> Held {
    let engine = &world.engine;
    let policy = engine.policy.clone().lock_owned().await;
    let snapshot = engine.snapshot_locked(&policy, NOW).await.unwrap();
    let period = policy.record_epoch_settings(PERIOD_KEY, NOW).await.unwrap();
    let quota = policy.outcome_quota_settings(QUOTA_KEY, NOW).await.unwrap();
    let version = policy.balance_version(NOW).await.unwrap();
    let config: SettlementConfig = serde_json::from_value(serde_json::json!({
        "epoch": {"purpose":"outcome-deposit-v1", "community":"example", "epoch":1,
            "valid_from":100_000, "valid_until":200_000, "public_key_der": public_key()},
        "policyEpoch": version.epoch, "periodSeconds": period.period_seconds, "quota": quota.quota,
        "pendingCapacity":8, "issuanceMembersCapacity":8, "roomEpochs":[]
    }))
    .unwrap();
    Current::new(
        publication::PublicationState {
            policy,
            snapshot,
            period_key: PERIOD_KEY.into(),
            period_seconds: period.period_seconds,
            version,
            floor: NOW,
        },
        config,
        QUOTA_KEY.into(),
        Arc::new(|| NOW),
    )
}

async fn blocking<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(work).await.unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_daily_check_spends_the_owner_and_the_boundary_walk() {
    let world = world().await;
    // A good second commits, a crossed second without a boundary changes nothing, and the
    // retained Policy is handed back for completion.
    let owner = held(&world).await;
    let probe = owner.clone();
    assert!(blocking(move || probe.check(NOW)).await.is_ok());
    let probe = owner.clone();
    assert!(
        !blocking(move || probe.boundary_crossed(NOW, NOW + 1))
            .await
            .unwrap()
    );
    assert!(owner.into_publication().is_ok());
    // A check older than the retained floor is refused and spends the owner.
    let owner = held(&world).await;
    let probe = owner.clone();
    assert!(blocking(move || probe.check(NOW - 1)).await.is_err());
    let probe = owner.clone();
    assert!(blocking(move || probe.check(NOW)).await.is_err());
    let probe = owner.clone();
    assert!(
        blocking(move || probe.boundary_crossed(NOW, NOW))
            .await
            .is_err()
    );
    assert_eq!(owner.into_publication().err(), Some(Error::Reconcile));
    // The boundary walk refuses a second that is not the one last checked ...
    let owner = held(&world).await;
    let probe = owner.clone();
    assert!(
        blocking(move || probe.boundary_crossed(NOW - 1, NOW))
            .await
            .is_err()
    );
    drop(owner);
    // ... and one that runs backwards.
    let owner = held(&world).await;
    let probe = owner.clone();
    assert!(
        blocking(move || probe.boundary_crossed(NOW, NOW - 1))
            .await
            .is_err()
    );
    drop(owner);
    // The snapshot and passport deadline is a boundary.
    let owner = held(&world).await;
    let probe = owner.clone();
    assert!(
        blocking(move || probe.boundary_crossed(NOW, EXPIRY))
            .await
            .unwrap()
    );
}

async fn corrupted(sql: String) -> std::result::Result<(), cgts::cblc::Error> {
    let world = world().await;
    let owner = held(&world).await;
    let db = world.db.community("example").unwrap();
    if let Err(error) = db.execute(&sql, ()).await {
        panic!("{sql}: {error:?}");
    }
    blocking(move || owner.check(NOW)).await
}

#[tokio::test(flavor = "multi_thread")]
async fn corrupted_stored_rulebook_rows_refuse_the_daily_check() {
    assert!(matches!(
        corrupted("UPDATE rulebook_revision SET policy_epoch = 1000".into()).await,
        Err(cgts::cblc::Error::Admission)
    ));
    assert!(matches!(
        corrupted(format!(
            "INSERT INTO community_value (revision, entry_key, payload) VALUES (1, '{}', 'false')",
            crbk::gate_key(crbk::GateLevel::Community, "dev-test")
        ))
        .await,
        Err(cgts::cblc::Error::Admission)
    ));
}
