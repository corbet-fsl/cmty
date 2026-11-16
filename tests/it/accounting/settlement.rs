//! Actual Policy writer -> native daily owner -> original signed Balance/Beacon.
//! The untouched activation proof initializes only this empty native owner;
//! these tests do not claim a member account or a changed-inbox R2 opening.
use super::*;
use crate::support;
use cmty::cgts::cblc::{
    settlement::{SettlementConfig, SettlementIssuer},
    storage::{AccountStorage, MemoryStore},
};
use cplc::Storage as _;
use cpsd::rand::SeedableRng;
use openssl::rsa::Rsa;
use serde_json::{Value, json};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use zeroize::Zeroizing;
#[path = "settlement/native.rs"]
mod native;

// The member world's community: its extension and activation name it.
const REALM: &str = "example";
// The fixture timeline (key expiry at +200, settlement window +100..+200, owner snapshot end +190)
// runs on the member world's own clock: its ledger policy is valid from NOW, day-aligned.
pub(super) const BASE: u64 = 1_799_971_200;
const AT: u64 = BASE + 114;
pub(super) const PERIOD_KEY: &str = "record/window";
pub(super) const QUOTA_KEY: &str = "outcomes/allowance";

pub(super) type Host = Community<
    cmty::storage::LibsqlStorage,
    cmbr::LibsqlStorage,
    Authority,
    Clock,
    cgts::LibsqlStore,
    cgts::LegalGate<cgts::legal_storage::LibsqlStore, Authority>,
    cmty::adapters::SharedRulebook<crbk::LibsqlStore>,
    PublicationStore,
    csgn::LibsqlStore,
>;

// The actual SQL owner still performs every CAS. This bounded test boundary
// advances the SAME trusted clock only after the awaited real Balance write.
pub(super) struct PublicationStore {
    inner: cplc::LibsqlStore,
    clock: Clock,
    late: Arc<AtomicBool>,
    advanced: Arc<AtomicBool>,
}
impl cplc::Storage for PublicationStore {
    fn community(&self) -> &str {
        self.inner.community()
    }
    async fn load(&self) -> cplc::Result<Option<cplc::StoredPolicy>> {
        self.inner.load().await
    }
    async fn compare_exchange(
        &self,
        expected: Option<u64>,
        next: &cplc::StoredPolicy,
    ) -> cplc::Result<()> {
        self.inner.compare_exchange(expected, next).await?;
        let value = serde_json::to_value(next).unwrap();
        if value["balance"]["cose"].is_array() && self.late.swap(false, Ordering::SeqCst) {
            self.clock.0.store((BASE + 200) as i64, Ordering::SeqCst);
            self.advanced.store(true, Ordering::SeqCst);
        }
        Ok(())
    }
    async fn compare_exchange_checked<G: crbk::CommitGuard>(
        &self,
        expected: Option<u64>,
        next: &cplc::StoredPolicy,
        guard: &mut G,
    ) -> cplc::Result<()> {
        self.inner
            .compare_exchange_checked(expected, next, guard)
            .await
    }
}

pub(super) struct Fixture {
    pub(super) host: Host,
    pub(super) clock: Clock,
    pub(super) store: MemoryStore,
    pub(super) late: Arc<AtomicBool>,
    pub(super) advanced: Arc<AtomicBool>,
    // Set whenever the native ledger samples its decision clock.
    pub(super) sampled: Arc<AtomicBool>,
    pub(super) _db: crlt::Db,
    pub(super) _directory: tempfile::TempDir,
}
pub(super) async fn fixture() -> Fixture {
    fixture_until(BASE + 2000).await
}
async fn fixture_until(valid_until: u64) -> Fixture {
    let directory = tempfile::tempdir().unwrap();
    let db = support::open(
        &format!(
            "file://{}",
            directory.path().join("settlement.db").display()
        ),
        "",
    )
    .await;
    let clock = Clock(Arc::new(AtomicI64::new(AT as i64)));
    let late = Arc::new(AtomicBool::new(false));
    let advanced = Arc::new(AtomicBool::new(false));
    let rules_store = cmty::adapters::SharedRulebook::new(crbk::LibsqlStore::new(db.clone()));
    // Policy's original day-rounded signatures require an independently
    // provisioned key active at the day start of the world clock, not a fabricated captured signature.
    let signer = csgn::PersistentSigner::create(
        csgn::LibsqlStore::new(db.community(REALM).unwrap()),
        REALM,
        csgn::SecretKey::from_seed(&mut [31; 32]),
        BASE,
        86_400,
    )
    .await
    .unwrap();
    let mut policy = cplc::Policy::create(
        rules_store,
        PublicationStore {
            inner: cplc::LibsqlStore::new(&db, REALM).unwrap(),
            clock: clock.clone(),
            late: late.clone(),
            advanced: advanced.clone(),
        },
        signer,
        cplc::Config {
            credential_action: ADMISSION_ACTION.into(),
            snapshot_validity: 86_400,
        },
    )
    .await
    .unwrap();
    let mut rules = support::rulebook();
    crbk::RecordEpochSettings::define(&mut rules, PERIOD_KEY).unwrap();
    crbk::OutcomeQuotaSettings::define(&mut rules, QUOTA_KEY).unwrap();
    rules.set_community(PERIOD_KEY, Some(json!(100))).unwrap();
    rules.set_community(QUOTA_KEY, Some(json!(4))).unwrap();
    policy
        .schedule_rules(
            None,
            crbk::Change {
                rulebook: rules,
                announced_at: AT as i64,
                effective_at: AT as i64,
                notice_seconds: 0,
                policy_epoch: 1,
            },
        )
        .await
        .unwrap();
    let mut schema = support::schema(3);
    schema.community = REALM.into();
    policy.set_schema(schema).await.unwrap();
    let trust = AdmissionTrust {
        community_id: REALM.into(),
        policy_digest: B64.encode(&[3; 32]),
        policy_keys: policy.key_ring().unwrap().clone(),
    };
    let store = MemoryStore::default();
    let native_store = store.clone();
    let read = clock.clone();
    let sampled = Arc::new(AtomicBool::new(false));
    let flag = sampled.clone();
    let service = tokio::task::spawn_blocking(move || {
        let ledger = native::ledger(trust, native_store);
        AccountService::new(
            ledger,
            move || {
                flag.store(true, Ordering::SeqCst);
                clbs::Clock::now(&read).unwrap() as u64
            },
            1024 * 1024,
        )
        .unwrap()
        // The public fixture issuer, recorded as the ledger's open issuer key; its
        // certificates bind the fixture community identity.
        .with_extension_issuer(
            cssr::certificate::CertificateIssuer::new(&[3; 32]).unwrap(),
            [0x1d; 32],
        )
        .unwrap()
    })
    .await
    .unwrap();
    let mut rng = cpsd::rand::rngs::StdRng::seed_from_u64(42);
    let gate = cpsd::GateId::new("global-test").unwrap();
    let issuer = cpsd::IssuerKey::generate(
        &mut rng,
        cpsd::KeyId::new("original-host-fixture").unwrap(),
        vec![gate.clone()],
    )
    .unwrap();
    let host = Community::new(
        cmty::storage::LibsqlStorage::new(&db, cpsd::CommunityId::new(REALM).unwrap(), 32).unwrap(),
        vec![issuer.public_key().clone()],
        Parts {
            membership: support::members_in(&db, clock.clone(), REALM),
            gates: support::gates_in(&db, REALM),
            policy,
        },
        Config {
            passport: PassportPolicy {
                epoch: 7,
                valid_until: BASE + 86_400,
                gates: [gate].into(),
            },
            valid_until,
            challenge_lifetime: 60,
        },
    )
    .unwrap()
    .with_native_account_service(service)
    .await
    .unwrap();
    Fixture {
        host,
        clock,
        store,
        late,
        advanced,
        sampled,
        _db: db,
        _directory: directory,
    }
}

pub(super) fn issuer() -> (SettlementConfig, SettlementIssuer) {
    let rsa = Rsa::generate(3072).unwrap();
    let raw = Zeroizing::new(rsa.private_key_to_der().unwrap());
    let config: SettlementConfig = serde_json::from_value(json!({
        "epoch": {"purpose":"outcome-deposit-v1", "community":REALM, "epoch":BASE / 100 + 1,
            "valid_from":(BASE + 100) * 1000, "valid_until":(BASE + 200) * 1000,
            "public_key_der":rsa.public_key_to_der().unwrap()},
        "policyEpoch":3, /* the fixture policy epoch after its rulebook and schema installs */ "periodSeconds":100, "quota":4,
        "pendingCapacity":8, "issuanceMembersCapacity":8, "roomEpochs":[]
    }))
    .unwrap();
    let issuer = SettlementIssuer::from_pkcs1_der(config.epoch.clone(), &raw).unwrap();
    (config, issuer)
}
pub(super) fn clock(clock: Clock) -> Arc<dyn Fn() -> u64 + Send + Sync> {
    Arc::new(move || clbs::Clock::now(&clock).unwrap() as u64)
}
fn snapshot(store: &mut MemoryStore) -> Vec<(Vec<u8>, Value)> {
    let mut tx = AccountStorage::transaction(store).unwrap();
    let rows = tx.current_range(&[0], &[255], 1024).unwrap();
    tx.rollback().unwrap();
    rows
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn actual_policy_authorizes_daily_mode_and_publishes_its_exact_native_capability() {
    let mut f = fixture().await;
    let shutdown = f.host.account_shutdown().unwrap();
    let (config, issuer) = issuer();
    let feed = f
        .host
        .reconcile_account_settlement(
            PERIOD_KEY,
            QUOTA_KEY,
            config.clone(),
            issuer,
            "host-incarnation".into(),
            clock(f.clock.clone()),
        )
        .await
        .unwrap();
    let policy = f.host.policy().lock().await;
    let signed = policy
        .key_ring()
        .unwrap()
        .verify(
            feed.balance.as_ref().unwrap(),
            csgn::Kind::SettingsSnapshot,
            AT,
        )
        .unwrap();
    let material: cplc::PublicVerifierMaterial = serde_json::from_slice(signed.payload()).unwrap();
    assert_eq!(material.policy_epoch, policy.epoch(AT).await.unwrap());
    let cap = material.settlement.as_ref().unwrap();
    assert!(cap.epoch == config.epoch);
    assert_eq!(cap.policy_epoch, material.policy_epoch);
    assert_eq!((cap.period_seconds, cap.quota), (100, 4));
    assert!(material.record_epoch.is_none());
    // Bootstrap G5 descriptor authority never fabricates a G2 frontier.
    let durable = snapshot(&mut f.store);
    assert!(
        durable
            .iter()
            .any(|(key, _)| key.as_slice() == b"settlement-mode:v1")
    );
    assert!(!durable.iter().any(|(key, _)| key.first() == Some(&1)));
    drop(policy);
    shutdown.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn awaited_balance_publication_at_exclusive_key_expiry_is_uncertain_and_fences_service() {
    let mut f = fixture().await;
    let shutdown = f.host.account_shutdown().unwrap();
    let (config, issuer) = issuer();
    f.late.store(true, Ordering::SeqCst);
    assert!(matches!(
        f.host
            .reconcile_account_settlement(
                PERIOD_KEY,
                QUOTA_KEY,
                config,
                issuer,
                "host-incarnation".into(),
                clock(f.clock.clone())
            )
            .await,
        Err(Error::Reconcile)
    ));
    assert!(f.advanced.load(Ordering::SeqCst));
    assert_eq!(clbs::Clock::now(&f.clock).unwrap(), (BASE + 200) as i64);
    let stored = cplc::LibsqlStore::new(&f._db, REALM)
        .unwrap()
        .load()
        .await
        .unwrap()
        .unwrap();
    assert!(serde_json::to_value(stored).unwrap()["balance"]["cose"].is_array());
    let rows = snapshot(&mut f.store);
    assert!(
        rows.iter()
            .any(|(key, _)| key.as_slice() == b"settlement-mode:v1")
    );
    // The real mode and Balance may already have committed. No successful feed
    // or known-no-effect refusal is reported; another native call stays fenced.
    assert!(matches!(
        f.host
            .publish_account_material(PERIOD_KEY, || BASE + 200)
            .await,
        Err(Error::Reconcile)
    ));
    shutdown.shutdown().await.unwrap();
}

// The snapshot deadline of these fixtures: a scheduled boundary of the daily
// owner before the settlement window ends (200).
const OWNER_UNTIL: u64 = BASE + 190;

/// Reconcile while the trusted clock jumps to `target` inside the daily owner's
/// commit decision: after the ledger sampled its decision time, during the
/// owner reads. Returns whether the jump happened.
async fn reconcile_across(target: u64) -> (bool, Result<Arc<cplc::cbcn::Feed>>) {
    let f = fixture_until(OWNER_UNTIL).await;
    let shutdown = f.host.account_shutdown().unwrap();
    let (config, issuer) = issuer();
    f.sampled.store(false, Ordering::SeqCst);
    let (sampled, jumped) = (f.sampled.clone(), Arc::new(AtomicBool::new(false)));
    let (done, live) = (jumped.clone(), f.clock.clone());
    let result = f
        .host
        .reconcile_account_settlement(
            PERIOD_KEY,
            QUOTA_KEY,
            config,
            issuer,
            "host-incarnation".into(),
            Arc::new(move || {
                if sampled.load(Ordering::SeqCst) && !done.swap(true, Ordering::SeqCst) {
                    live.0.store(target as i64, Ordering::SeqCst);
                }
                clbs::Clock::now(&live).unwrap() as u64
            }),
        )
        .await;
    shutdown.shutdown().await.unwrap();
    (jumped.load(Ordering::SeqCst), result)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn crossed_seconds_inside_daily_owner_reads_commit_without_a_scheduled_boundary() {
    let (jumped, result) = reconcile_across(OWNER_UNTIL - 1).await;
    assert!(jumped);
    result.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scheduled_boundary_crossed_inside_daily_owner_reads_refuses_commit() {
    let (jumped, result) = reconcile_across(OWNER_UNTIL).await;
    assert!(jumped);
    assert!(matches!(result, Err(Error::Reconcile)));
}
#[path = "settlement/gaps.rs"]
mod gaps;
#[path = "settlement/rows.rs"]
mod rows;

/// One registered member of the host at AT (its passkey row is what a revocation event names).
/// The fixture's passport issuer is derived again from the same seed and key id.
async fn registered_member(f: &Fixture) -> String {
    let mut rng = cpsd::rand::rngs::StdRng::seed_from_u64(42);
    let gate = cpsd::GateId::new("global-test").unwrap();
    let issuer = cpsd::IssuerKey::generate(
        &mut rng,
        cpsd::KeyId::new("original-host-fixture").unwrap(),
        vec![gate.clone()],
    )
    .unwrap();
    let secret = cpsd::HolderSecret::generate(&mut rng);
    let store = cpsd::MemoryStore::new(cpsd::CommunityId::new("issuer").unwrap(), 10).unwrap();
    let issuance = cpsd::AuthenticatedIssuance::new([1; 32], [2; 32]);
    let challenge =
        cpsd::issuance_challenge(&mut rng, &store, issuer.public_key(), &issuance, AT + 60)
            .await
            .unwrap();
    let (request, pending) =
        cpsd::request_issue(&mut rng, &secret, issuer.public_key(), &challenge).unwrap();
    let blind = cpsd::issue_blind_once(
        &mut rng,
        &store,
        &issuer,
        &issuance,
        &request,
        &challenge,
        &cpsd::PassportAttributes::new(BASE + 86_400, 7).with_gate(gate, BASE + 86_400),
        AT,
    )
    .await
    .unwrap();
    let passport = pending.finish(&blind).unwrap();
    let challenge = f.host.begin(&mut rng, AT).await.unwrap();
    let origin = cpsd::AuthenticatedCommunity::from_authenticated_origin(
        f.host.community().clone(),
        f.host.snapshot(AT).await.unwrap().signing_keys,
    );
    let presentation = passport
        .present(&mut rng, &origin, challenge.signed_request(), AT)
        .unwrap();
    let verified = f
        .host
        .verify(&mut rng, &challenge, &presentation, AT)
        .await
        .unwrap();
    let subject = verified.member_id().to_owned();
    let (request, pending) = f
        .host
        .begin_registration(verified, ckyh::Uuid::from_u128(1), AT)
        .await
        .unwrap();
    let mut token = support::SoftwareToken::new(true).unwrap().0;
    let mut options = request.public_key;
    options
        .authenticator_selection
        .as_mut()
        .unwrap()
        .require_resident_key = false;
    let registered = token
        .perform_register(ckyh::Url::parse(support::ORIGIN).unwrap(), options, 300_000)
        .unwrap();
    f.host
        .membership()
        .finish_registration(pending, registered.into())
        .await
        .unwrap();
    subject
}

fn live(clock: &Clock) -> impl Fn() -> u64 + Send + Sync + 'static {
    let clock = clock.clone();
    move || clbs::Clock::now(&clock).unwrap() as u64
}

/// Whether the community's Balance publication is current at AT under the current epoch.
async fn balance_current(f: &Fixture) -> bool {
    let policy = f.host.policy().lock().await;
    let epoch = policy.epoch(AT).await.unwrap();
    let Ok(Some(bytes)) = policy.balance_publication(AT).await else {
        return false;
    };
    let signed = policy
        .key_ring()
        .unwrap()
        .verify(&bytes, csgn::Kind::SettingsSnapshot, AT)
        .unwrap();
    let material: cplc::PublicVerifierMaterial = serde_json::from_slice(signed.payload()).unwrap();
    material.policy_epoch == epoch
}

/// L20261114e (P2): a revocation advances the community policy epoch, which invalidates the
/// Balance publication. The slot build that flushes it republishes the host's last Balance
/// publication at once, so the current enrollment expectations are answered. This fixture has
/// no common roster publisher, so the build then stops at it (Reconcile) instead of at Policy;
/// the Balance being current afterwards shows that the repeat itself succeeded.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_revocation_republishes_the_hosts_last_balance_before_the_next_slot() {
    use cmbr::Storage as _;
    let f = fixture().await;
    let shutdown = f.host.account_shutdown().unwrap();
    let member = registered_member(&f).await;
    f.host
        .publish_account_material(PERIOD_KEY, live(&f.clock))
        .await
        .unwrap();
    assert!(balance_current(&f).await);
    let epoch = f.host.policy().lock().await.epoch(AT).await.unwrap();
    cmbr::LibsqlStorage::new(&f._db, REALM)
        .unwrap()
        .signal_revocation(&member)
        .await
        .unwrap();
    let built = f.host.publish_account_checkpoint(live(&f.clock)).await;
    assert!(matches!(built, Err(Error::Reconcile)), "{:?}", built.err());
    assert!(f.host.policy().lock().await.epoch(AT).await.unwrap() > epoch);
    assert!(balance_current(&f).await);
    shutdown.shutdown().await.unwrap();
}

/// L20261114e (P2): the revocation was flushed by another caller first (cvld flushes right after
/// a device removal, before any slot build). The next slot build still republishes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_revocation_flushed_elsewhere_still_republishes_the_balance_before_the_next_slot() {
    use cmbr::Storage as _;
    let f = fixture().await;
    let shutdown = f.host.account_shutdown().unwrap();
    let member = registered_member(&f).await;
    f.host
        .publish_account_material(PERIOD_KEY, live(&f.clock))
        .await
        .unwrap();
    cmbr::LibsqlStorage::new(&f._db, REALM)
        .unwrap()
        .signal_revocation(&member)
        .await
        .unwrap();
    assert_eq!(f.host.flush_revocations(AT).await.unwrap(), 1);
    assert!(!balance_current(&f).await);
    let built = f.host.publish_account_checkpoint(live(&f.clock)).await;
    assert!(matches!(built, Err(Error::Reconcile)), "{:?}", built.err());
    assert!(balance_current(&f).await);
    shutdown.shutdown().await.unwrap();
}

/// P2 stays inside L20261114e: a revocation without an earlier host publication through the
/// community (here the Balance came from the settlement reconciliation) has nothing to repeat,
/// so the slot build refuses as before, with Policy, until the host republishes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_revocation_without_a_host_publication_through_the_community_is_not_republished() {
    use cmbr::Storage as _;
    let f = fixture().await;
    let shutdown = f.host.account_shutdown().unwrap();
    let member = registered_member(&f).await;
    let (config, settlement) = issuer();
    f.host
        .reconcile_account_settlement(
            PERIOD_KEY,
            QUOTA_KEY,
            config,
            settlement,
            "host-incarnation".into(),
            clock(f.clock.clone()),
        )
        .await
        .unwrap();
    assert!(balance_current(&f).await);
    cmbr::LibsqlStorage::new(&f._db, REALM)
        .unwrap()
        .signal_revocation(&member)
        .await
        .unwrap();
    let built = f.host.publish_account_checkpoint(live(&f.clock)).await;
    assert!(matches!(built, Err(Error::Policy)), "{:?}", built.err());
    assert!(!balance_current(&f).await);
    shutdown.shutdown().await.unwrap();
}

/// P2 stays inside L20261114e: an epoch advance that is not a revocation is not republished by
/// the slot build (host maintenance does that); the build refuses as before, with Policy.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_epoch_advance_that_is_not_a_revocation_is_not_republished_by_the_slot_build() {
    let f = fixture().await;
    let shutdown = f.host.account_shutdown().unwrap();
    f.host
        .publish_account_material(PERIOD_KEY, live(&f.clock))
        .await
        .unwrap();
    assert!(balance_current(&f).await);
    f.host.policy().lock().await.bump_epoch().await.unwrap();
    let built = f.host.publish_account_checkpoint(live(&f.clock)).await;
    assert!(matches!(built, Err(Error::Policy)), "{:?}", built.err());
    assert!(!balance_current(&f).await);
    shutdown.shutdown().await.unwrap();
}

/// L20261114e (P2): the repeat runs once per revocation advance. When it cannot publish (here the
/// native owner is already shut down, so the publication is fenced: Reconcile), that is the
/// build's error; the next build does not repeat it and refuses as before, with Policy, until
/// the host republishes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_repeat_is_that_builds_error_and_the_next_build_refuses_as_before() {
    use cmbr::Storage as _;
    let f = fixture().await;
    let shutdown = f.host.account_shutdown().unwrap();
    let member = registered_member(&f).await;
    f.host
        .publish_account_material(PERIOD_KEY, live(&f.clock))
        .await
        .unwrap();
    cmbr::LibsqlStorage::new(&f._db, REALM)
        .unwrap()
        .signal_revocation(&member)
        .await
        .unwrap();
    shutdown.shutdown().await.unwrap();
    let built = f.host.publish_account_checkpoint(live(&f.clock)).await;
    assert!(matches!(built, Err(Error::Reconcile)), "{:?}", built.err());
    assert!(!balance_current(&f).await);
    let built = f.host.publish_account_checkpoint(live(&f.clock)).await;
    assert!(matches!(built, Err(Error::Policy)), "{:?}", built.err());
}
