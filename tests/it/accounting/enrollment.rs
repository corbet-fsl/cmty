//! Genuine passport/WebAuthn/Policy/device intake through the combined owner.
//! Checkpoint operations do not invoke a proof or establish initialized custody.
//! The actual native verifier is configured from required authenticated artifacts.
use super::*;
use cmty::cgts::cblc::{enrollment::*, storage::MemoryStore};
#[path = "enrollment/authority.rs"]
mod authority;
#[path = "enrollment/cuts.rs"]
mod cuts;
#[path = "enrollment/history.rs"]
mod history;
#[path = "enrollment/native.rs"]
pub(super) mod native;
#[path = "enrollment/rows.rs"]
mod rows;
#[path = "enrollment/succession.rs"]
mod succession;

type LiveClock = Box<dyn Fn() -> u64 + Send>;

fn delegation(grant: AdmissionGrant) -> AccountingDelegation {
    let device = SigningKey::from_bytes(&[13; 32]);
    let root = SigningKey::from_bytes(&[3; 32]);
    let mut authorization = DeviceAuthorization {
        version: 1,
        community_id: grant.community_id.clone(),
        member_id: grant.member_id.clone(),
        root_public_key: B64.encode(&root.verifying_key().to_bytes()),
        device_public_key: grant.chat_public_key.clone(),
        issued_at: NOW,
        expires_at: grant.expires_at,
        signature: String::new(),
    };
    authorization.signature = B64.encode(
        &root
            .sign(&device_authorization_bytes(&authorization).unwrap())
            .to_bytes(),
    );
    let end = grant.expires_at;
    let mut value = AccountingDelegation {
        version: 1,
        hash_scheme: ACCOUNT_HASH_SCHEME.into(),
        admission: grant,
        authorization,
        // The genuine P-256 generator point, authorized as an independently-held
        // fixture key. No separate P-256 PoP or initialized account is claimed.
        account_public_key: concat!(
            "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
            "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
        )
        .into(),
        state_secret_commitment: format!("{:064x}", 7),
        issued_at: NOW,
        expires_at: end,
        signature: String::new(),
    };
    value.signature = B64.encode(&device.sign(&value.signing_bytes().unwrap()).to_bytes());
    value
}

async fn install(
    engine: Engine<cmty::storage::LibsqlStorage>,
    trust: AdmissionTrust,
    clock: Clock,
) -> Engine<cmty::storage::LibsqlStorage> {
    let read = clock.clone();
    install_with_clock(
        engine,
        trust,
        clock,
        Box::new(move || clbs::Clock::now(&read).unwrap() as u64),
    )
    .await
}

async fn install_with_clock(
    engine: Engine<cmty::storage::LibsqlStorage>,
    trust: AdmissionTrust,
    clock: Clock,
    publisher_clock: LiveClock,
) -> Engine<cmty::storage::LibsqlStorage> {
    let (service, publisher) = services(trust, clock, publisher_clock).await;
    engine
        .with_native_account_enrollment(service, publisher)
        .await
        .unwrap()
}

async fn services(
    trust: AdmissionTrust,
    clock: Clock,
    publisher_clock: LiveClock,
) -> (
    AccountService<NativeAccountVerifier, LiveClock>,
    EnrollmentService<LiveClock>,
) {
    let read = clock.clone();
    let ledger_clock: LiveClock = Box::new(move || clbs::Clock::now(&read).unwrap() as u64);
    services_with(trust, publisher_clock, ledger_clock).await
}

async fn services_with(
    trust: AdmissionTrust,
    publisher_clock: LiveClock,
    ledger_clock: LiveClock,
) -> (
    AccountService<NativeAccountVerifier, LiveClock>,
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
        // This is the original actual RAM transaction owner, not an accepting
        // storage callback. Its lack of process restart durability is explicit.
        let ledger = AccountLedger::with_store(
            store.clone(),
            trust,
            ledger_policy(),
            native::verifier(),
            operator.clone(),
        )
        .unwrap();
        let service = AccountService::new(ledger, ledger_clock, 1024 * 1024).unwrap();
        let publisher = EnrollmentService::new(
            EnrollmentStore::new(store, config).unwrap(),
            operator,
            publisher_clock,
        )
        .unwrap();
        (service, publisher)
    })
    .await
    .unwrap()
}

async fn member() -> (Fixture<cmty::storage::LibsqlStorage>, AccountingDelegation) {
    let mut f = fixture(EXPIRY, EXPIRY).await;
    let trust = publish_original_balance(&f).await;
    let Outcome::Issued(issued) = issue_account(&mut f, DEVICES[0]).await.unwrap() else {
        panic!("actual passport admission and Policy grant")
    };
    let value = delegation(issued.account.unwrap());
    f.engine = install(f.engine, trust, f.clock.clone()).await;
    (f, value)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn genuine_member_delegation_common_install_and_exact_retry_use_one_native_owner() {
    let (f, value) = member().await;
    let auth = Arc::new(f.auth.authentication.clone());
    let session: Arc<dyn AccountSession> = Arc::new(Session(f.clock.clone()));
    let entry = f
        .engine
        .enroll_account(auth.clone(), value.clone(), NOW, session.clone())
        .await
        .unwrap();
    assert_eq!(entry.member_id, value.admission.member_id);
    assert_eq!(
        entry.delegation_digest,
        data_encoding::HEXLOWER.encode(&value.digest().unwrap())
    );
    let retry = f
        .engine
        .enroll_account(auth, value.clone(), NOW, session)
        .await
        .unwrap();
    assert_eq!(retry, entry);
    let read = f.clock.clone();
    let publication = f
        .engine
        .publish_account_checkpoint(move || clbs::Clock::now(&read).unwrap() as u64)
        .await
        .unwrap();
    assert_eq!(publication.delegations.len(), 1);
    assert_eq!(publication.delegations[0].entry, entry);
    publication
        .verify_signature(&SigningKey::from_bytes(&[9; 32]).verifying_key().to_bytes())
        .unwrap();
    let read = f.clock.clone();
    let retry = f
        .engine
        .publish_account_checkpoint(move || clbs::Clock::now(&read).unwrap() as u64)
        .await
        .unwrap();
    assert_eq!(
        serde_json::to_vec(&retry).unwrap(),
        serde_json::to_vec(&publication).unwrap()
    );
    // No native proof was submitted; the installed common checkpoint is not an
    // accepted account statement, Record proof, wallet opening or G2 result.
    f.engine
        .account_shutdown()
        .unwrap()
        .shutdown()
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wrong_current_expectations_cannot_enroll_or_publish() {
    let (f, value) = member().await;
    let auth = Arc::new(f.auth.authentication.clone());
    let session: Arc<dyn AccountSession> = Arc::new(Session(f.clock.clone()));
    let mut changed = value.clone();
    changed.admission.passport_policy_digest = B64.encode(&[99; 32]);
    assert!(matches!(
        f.engine
            .enroll_account(auth.clone(), changed, NOW, session.clone())
            .await,
        Err(Error::Membership)
    ));
    // A genuine device signature still cannot alter immutable expected digest.
    let mut changed = value.clone();
    changed.admission.policy_digest = B64.encode(&[98; 32]);
    changed.signature = B64.encode(
        &SigningKey::from_bytes(&[13; 32])
            .sign(&changed.signing_bytes().unwrap())
            .to_bytes(),
    );
    assert!(matches!(
        f.engine
            .enroll_account(auth.clone(), changed, NOW, session.clone())
            .await,
        Err(Error::Gate)
    ));
    // Both failed intakes left the original roster empty; no empty publication
    // or root is manufactured by the real publisher.
    let read = f.clock.clone();
    assert!(matches!(
        f.engine
            .publish_account_checkpoint(move || clbs::Clock::now(&read).unwrap() as u64)
            .await,
        Err(Error::Reconcile)
    ));
    f.engine.policy().lock().await.bump_epoch().await.unwrap();
    assert!(matches!(
        f.engine.enroll_account(auth, value, NOW, session).await,
        Err(Error::Membership)
    ));
    f.engine
        .account_shutdown()
        .unwrap()
        .shutdown()
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn absent_common_publisher_does_not_upgrade_a_genuine_member_or_publication() {
    let mut f = fixture(EXPIRY, EXPIRY).await;
    publish_original_balance(&f).await;
    let Outcome::Issued(issued) = issue_account(&mut f, DEVICES[0]).await.unwrap() else {
        panic!("genuine grant")
    };
    let value = delegation(issued.account.unwrap());
    assert!(matches!(
        f.engine
            .enroll_account(
                Arc::new(f.auth.authentication),
                value,
                NOW,
                Arc::new(Session(f.clock.clone()))
            )
            .await,
        Err(Error::AccountUnavailable)
    ));
    assert!(matches!(
        f.engine.publish_account_checkpoint(|| NOW).await,
        Err(Error::AccountUnavailable)
    ));
}

// A scheduled rulebook activation (a policy epoch transition): a boundary of
// the publisher's schedule before the end of the current checkpoint slot
// (NOW + 800). Snapshot deadlines cannot lie inside a published slot.
const RULES_AT: u64 = NOW + 100;

/// Publish the current slot while the trusted clock jumps to `target` inside
/// the publisher's commit decision: after the ledger sampled its decision time,
/// during the publisher's owner reads. Returns whether the jump happened.
async fn publish_across(target: u64) -> (bool, Result<EnrollmentPublication>) {
    use std::sync::atomic::{AtomicBool, Ordering};
    let mut f = fixture(EXPIRY, EXPIRY).await;
    let trust = publish_original_balance(&f).await;
    let Outcome::Issued(issued) = issue_account(&mut f, DEVICES[0]).await.unwrap() else {
        panic!("actual passport admission and Policy grant")
    };
    let value = delegation(issued.account.unwrap());
    // Both native clocks report every sample of a ledger decision time.
    let sampled = Arc::new(AtomicBool::new(false));
    let sampling = |flag: Arc<AtomicBool>, read: Clock| -> LiveClock {
        Box::new(move || {
            flag.store(true, Ordering::SeqCst);
            clbs::Clock::now(&read).unwrap() as u64
        })
    };
    let (service, publisher) = services_with(
        trust,
        sampling(sampled.clone(), f.clock.clone()),
        sampling(sampled.clone(), f.clock.clone()),
    )
    .await;
    f.engine = f
        .engine
        .with_native_account_enrollment(service, publisher)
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
    f.engine
        .policy()
        .lock()
        .await
        .schedule_rules(
            Some(1),
            crbk::Change {
                rulebook: rulebook(),
                announced_at: NOW as i64,
                effective_at: RULES_AT as i64,
                notice_seconds: 0,
                policy_epoch: 2,
            },
        )
        .await
        .unwrap();
    sampled.store(false, Ordering::SeqCst);
    let jumped = Arc::new(AtomicBool::new(false));
    let (done, clock) = (jumped.clone(), f.clock.clone());
    let result = f
        .engine
        .publish_account_checkpoint(move || {
            if sampled.load(Ordering::SeqCst) && !done.swap(true, Ordering::SeqCst) {
                clock.0.store(target as i64, Ordering::SeqCst);
            }
            clbs::Clock::now(&clock).unwrap() as u64
        })
        .await;
    f.engine
        .account_shutdown()
        .unwrap()
        .shutdown()
        .await
        .unwrap();
    (jumped.load(Ordering::SeqCst), result)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn crossed_second_inside_publisher_reads_commits_without_a_scheduled_boundary() {
    // Seconds crossed up to just before the boundary: the decision at the
    // sampled time stays valid and commits.
    let (jumped, result) = publish_across(RULES_AT - 1).await;
    assert!(jumped, "{:?}", result.as_ref().err());
    assert_eq!(result.unwrap().delegations.len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scheduled_boundary_crossed_inside_publisher_reads_refuses_commit() {
    let (jumped, result) = publish_across(RULES_AT).await;
    assert!(jumped);
    assert!(matches!(result, Err(Error::Reconcile)));
}
#[path = "enrollment/gaps.rs"]
mod gaps;

/// The roster slot builder asks the member registry (`RosterDevices`) at build time: a slot
/// holds a delegation whose device the registry lists, and the next slot leaves it out once
/// the registry no longer lists that device, although the delegation itself has not expired
/// (it lives until the grant's end). The registry row is changed directly, without a
/// revocation event, so the answer of the registry is the only thing that differs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_next_slot_leaves_out_a_delegation_whose_device_the_registry_no_longer_lists() {
    use cmbr::Storage as _;
    let (f, value) = member().await;
    let auth = Arc::new(f.auth.authentication.clone());
    let session: Arc<dyn AccountSession> = Arc::new(Session(f.clock.clone()));
    // The delegation outlives both slots below: only the registry can leave it out.
    assert!(value.expires_at > NOW + 2_000);
    let pseudonym = value.admission.pseudonym.clone();
    let entry = f
        .engine
        .enroll_account(auth, value, NOW, session)
        .await
        .unwrap();
    let publish = |at: u64| {
        f.clock
            .0
            .store(at as i64, std::sync::atomic::Ordering::SeqCst);
        let read = f.clock.clone();
        f.engine
            .publish_account_checkpoint(move || clbs::Clock::now(&read).unwrap() as u64)
    };
    // The device is current: the registry answers yes and the slot holds the delegation.
    let first = publish(NOW).await.unwrap();
    assert_eq!(first.delegations.len(), 1);
    assert_eq!(first.delegations[0].entry, entry);
    // The registry stops listing the delegation's device.
    let registry = cmbr::LibsqlStorage::new(&f.db, "example").unwrap();
    registry
        .set_device_keys(&pseudonym, f.credential_id.as_ref(), &[])
        .await
        .unwrap();
    assert!(
        !f.engine
            .membership()
            .device_is_current(&pseudonym, &DEVICES[0])
            .await
            .unwrap()
    );
    // The next slot leaves the delegation out; with no other delegation there is no roster.
    assert!(matches!(publish(NOW + 1_000).await, Err(Error::Reconcile)));
    f.engine
        .account_shutdown()
        .unwrap()
        .shutdown()
        .await
        .unwrap();
}

/// Review L4: when the member registry cannot be read, `RosterDevices` answers an error and the
/// slot builder refuses the whole slot (fail closed), instead of admitting the delegation unchecked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unreadable_member_registry_refuses_the_next_slot() {
    let (f, value) = member().await;
    let auth = Arc::new(f.auth.authentication.clone());
    let session: Arc<dyn AccountSession> = Arc::new(Session(f.clock.clone()));
    assert!(value.expires_at > NOW + 2_000);
    let pseudonym = value.admission.pseudonym.clone();
    f.engine
        .enroll_account(auth, value, NOW, session)
        .await
        .unwrap();
    let publish = |at: u64| {
        f.clock
            .0
            .store(at as i64, std::sync::atomic::Ordering::SeqCst);
        let read = f.clock.clone();
        f.engine
            .publish_account_checkpoint(move || clbs::Clock::now(&read).unwrap() as u64)
    };
    assert_eq!(publish(NOW).await.unwrap().delegations.len(), 1);
    // The registry row of the member's device is unreadable (a text key where the registry
    // stores a 32-byte blob): every registry answer about this member is an error.
    let corrupted =
        f.db.community("example")
            .unwrap()
            .execute(
                "UPDATE cmbr_device_keys SET signing_key = ?1 WHERE subject = ?2",
                ["0".repeat(32), pseudonym.clone()],
            )
            .await
            .unwrap();
    assert_eq!(corrupted, 1);
    assert!(matches!(publish(NOW + 1_000).await, Err(Error::Reconcile)));
    f.engine
        .account_shutdown()
        .unwrap()
        .shutdown()
        .await
        .unwrap();
}

// L20261114e: one device revocation must not stop the roster. These are FLOW tests of the
// decided behaviour with one member; they also pass without the fix (with one member an older
// row and an empty roster refuse alike, and the host republish is modelled here). The red
// evidence of P1 is cblc's two-member slot test, that of P2 the `accounting::settlement` tests.
// The host's Balance republish after the epoch advance (cvld maintenance, or P2 at the next
// slot build) is modelled by publishing the fixture material again: this fixture's native
// owner holds no extension material, so it cannot publish its own.

/// Device key `removed` of the member leaves its lineage (`kept` remain): exactly the storage
/// steps of cmbr `revoke_device_key` (signal the revocation, then rebind the remaining keys).
/// Then the host flushes the revocation (cvld does so right after the removal), which advances
/// the community policy epoch, and republishes its Balance under the new epoch.
async fn remove_device(
    f: &Fixture<cmty::storage::LibsqlStorage>,
    pseudonym: &str,
    kept: &[[u8; 32]],
    removed: [u8; 32],
    at: u64,
) {
    use cmbr::Storage as _;
    let registry = cmbr::LibsqlStorage::new(&f.db, "example").unwrap();
    let mut before = kept.to_vec();
    before.push(removed);
    registry
        .set_device_keys(pseudonym, f.credential_id.as_ref(), &before)
        .await
        .unwrap();
    registry.signal_revocation(pseudonym).await.unwrap();
    registry
        .set_device_keys(pseudonym, f.credential_id.as_ref(), kept)
        .await
        .unwrap();
    let epoch = f.engine.policy().lock().await.epoch(at).await.unwrap();
    assert_eq!(f.engine.flush_revocations(at).await.unwrap(), 1);
    assert!(f.engine.policy().lock().await.epoch(at).await.unwrap() > epoch);
    publish_balance_at(f, at).await;
}

/// A second device of the member (not the one its delegation names; a lost phone).
fn other_device() -> [u8; 32] {
    SigningKey::from_bytes(&[14; 32]).verifying_key().to_bytes()
}

/// A fresh admission of the member's device at `at`, under the current policy epoch.
async fn admit_at(
    f: &mut Fixture<cmty::storage::LibsqlStorage>,
    device: [u8; 32],
    at: u64,
) -> cmty::Result<Outcome> {
    f.clock
        .0
        .store(at as i64, std::sync::atomic::Ordering::SeqCst);
    let (challenge, proof) = f.proof().await;
    f.engine
        .finish_account_with(
            &mut f.rng,
            &challenge,
            &proof,
            AccountAdmission {
                membership: Admission {
                    authentication: &f.auth.authentication,
                    session: &f.session,
                    creation: None,
                    devices: &DEVICES,
                    lease: crgs::YearMonth::new(2027, 9).unwrap(),
                },
                device,
            },
            at,
            async |_, _| Ok(Vec::new()),
        )
        .await
}

/// The member's device re-signs at `at` under a fresh admission and enrolls the delegation.
async fn re_sign(f: &mut Fixture<cmty::storage::LibsqlStorage>, at: u64) -> EnrollmentEntry {
    let Outcome::Issued(issued) = admit_at(f, DEVICES[0], at).await.unwrap() else {
        panic!("a fresh admission under the current epoch")
    };
    let mut value = delegation(issued.account.unwrap());
    // Signed now: the registry replaces a member's row only by a strictly later delegation.
    value.authorization.issued_at = at;
    value.authorization.signature = B64.encode(
        &SigningKey::from_bytes(&[3; 32])
            .sign(&device_authorization_bytes(&value.authorization).unwrap())
            .to_bytes(),
    );
    value.issued_at = at;
    value.signature = B64.encode(
        &SigningKey::from_bytes(&[13; 32])
            .sign(&value.signing_bytes().unwrap())
            .to_bytes(),
    );
    f.engine
        .enroll_account(
            Arc::new(f.auth.authentication.clone()),
            value,
            at,
            Arc::new(Session(f.clock.clone())),
        )
        .await
        .unwrap()
}

fn publish_at(
    f: &Fixture<cmty::storage::LibsqlStorage>,
    at: u64,
) -> impl std::future::Future<Output = Result<EnrollmentPublication>> + '_ {
    f.clock
        .0
        .store(at as i64, std::sync::atomic::Ordering::SeqCst);
    let read = f.clock.clone();
    f.engine
        .publish_account_checkpoint(move || clbs::Clock::now(&read).unwrap() as u64)
}

/// The member enrolls its first delegation at NOW, and the slot at NOW holds it.
async fn enrolled_in_first_slot(
    f: &Fixture<cmty::storage::LibsqlStorage>,
    value: AccountingDelegation,
) -> EnrollmentEntry {
    let entry = f
        .engine
        .enroll_account(
            Arc::new(f.auth.authentication.clone()),
            value,
            NOW,
            Arc::new(Session(f.clock.clone())),
        )
        .await
        .unwrap();
    let first = publish_at(f, NOW).await.unwrap();
    assert_eq!(first.delegations.len(), 1);
    assert_eq!(first.delegations[0].entry, entry);
    entry
}

/// L20261114e, replacing the red evidence of lane revslot (cmty@d5dea46, which expected the old
/// row to stay in the next slot: the declined P4/P5 behaviour): the member removes ANOTHER
/// device key, which advances the community policy epoch. The frozen slot keeps serving,
/// the member's device re-signs under the new epoch, and the next slot holds the member through
/// that delegation.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revoking_another_device_keeps_the_member_after_its_re_sign() {
    let (mut f, value) = member().await;
    let pseudonym = value.admission.pseudonym.clone();
    assert!(value.expires_at > NOW + 2_000);
    let first = enrolled_in_first_slot(&f, value).await;
    remove_device(&f, &pseudonym, &[DEVICES[0]], other_device(), NOW + 50).await;
    let same = publish_at(&f, NOW + 100).await.unwrap();
    assert_eq!(same.delegations.len(), 1);
    assert_eq!(same.delegations[0].entry, first);
    let resigned = re_sign(&mut f, NOW + 100).await;
    assert_ne!(resigned, first);
    let next = publish_at(&f, NOW + 1_000).await.unwrap();
    assert_eq!(next.delegations.len(), 1);
    assert_eq!(next.delegations[0].entry, resigned);
    assert_eq!(
        next.delegations[0].delegation.admission.policy_epoch,
        f.engine
            .policy()
            .lock()
            .await
            .epoch(NOW + 1_000)
            .await
            .unwrap()
    );
    f.engine
        .account_shutdown()
        .unwrap()
        .shutdown()
        .await
        .unwrap();
}

/// L20261114e: a member that was offline at the revocation is absent from the next slot (its
/// delegation is from the older epoch), and back in that slot once its device re-signs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_offline_members_older_epoch_delegation_is_left_out_until_it_re_signs() {
    let (mut f, value) = member().await;
    let pseudonym = value.admission.pseudonym.clone();
    enrolled_in_first_slot(&f, value).await;
    remove_device(&f, &pseudonym, &[DEVICES[0]], other_device(), NOW + 50).await;
    // The only delegation is from the older epoch: no current member, so no roster.
    assert!(matches!(
        publish_at(&f, NOW + 1_000).await,
        Err(Error::Reconcile)
    ));
    let resigned = re_sign(&mut f, NOW + 1_000).await;
    let next = publish_at(&f, NOW + 1_000).await.unwrap();
    assert_eq!(next.delegations.len(), 1);
    assert_eq!(next.delegations[0].entry, resigned);
    f.engine
        .account_shutdown()
        .unwrap()
        .shutdown()
        .await
        .unwrap();
}

/// L20261114e: the revoked device's OWN delegation stays out of the next slot, and that device
/// cannot re-sign: the registry no longer lists it, so no fresh admission names it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_revoked_devices_own_delegation_stays_out_and_it_cannot_re_sign() {
    let (mut f, value) = member().await;
    let pseudonym = value.admission.pseudonym.clone();
    enrolled_in_first_slot(&f, value).await;
    remove_device(&f, &pseudonym, &[other_device()], DEVICES[0], NOW + 50).await;
    assert!(
        !f.engine
            .membership()
            .device_is_current(&pseudonym, &DEVICES[0])
            .await
            .unwrap()
    );
    assert!(matches!(
        publish_at(&f, NOW + 1_000).await,
        Err(Error::Reconcile)
    ));
    assert!(admit_at(&mut f, DEVICES[0], NOW + 1_000).await.is_err());
    assert!(matches!(
        publish_at(&f, NOW + 1_000).await,
        Err(Error::Reconcile)
    ));
    f.engine
        .account_shutdown()
        .unwrap()
        .shutdown()
        .await
        .unwrap();
}
