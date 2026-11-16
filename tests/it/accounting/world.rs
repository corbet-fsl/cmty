//! Replay of the retained native member world (`tests/fixtures/member-world`, produced by
//! cblc `.ci/member-world.sh` with the real prover) through the real combined owner: a ledger
//! built from the capture's own policy, artifacts, activation, enrollment root and certificate
//! issuer; the capture's signed genesis and recipient requests replayed through the account
//! service; then the success paths of the owner. Nothing here is proved, signed for a proof or
//! fabricated: the only keys made here are the fixture's Policy grants and daily settlement key.
use super::*;
use crate::support::member_world::MemberWorld;
use cmty::cgts::cblc::{
    artifacts::{ArtifactBytes, ExtensionArtifacts, NativeVerifierOptions},
    contracts::{RecipientRequest, recipient_bytes},
    extensions::{Deposit, EXTENSION_PROOF_BYTES, ExtendedUpdate, ExtensionActivation},
    settlement::{
        SettlementConfig, SettlementPassRequest, SettlementStatus, SettlementSubmission,
        deposit_digest, settlement_pass_request_bytes,
    },
    storage::MemoryStore,
    verification::{ExtensionLimits, NativeExtensionVerifier},
};
use data_encoding::HEXLOWER;
use openssl::rsa::Rsa;
use serde_json::Value;
use std::{
    num::NonZeroUsize,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

const RECORD_KEY: &str = "record/window";
/// The capture's daily settlement shares the record period (its cuts are the record epochs).
const PERIOD: u64 = 100;
const INCARNATION: &str = "member-world-replay";

fn sha(bytes: &[u8]) -> String {
    HEXLOWER.encode(&Sha256::digest(bytes))
}

/// The capture's extension group: manifest, circuits, keys and the SRS, all read from the world
/// directory (CI assembles it from the capture and the retained group) and checked against the
/// digests member-world.json pins.
fn artifacts(world: &MemberWorld) -> ExtensionArtifacts {
    let setup = world.dir.join("setup");
    let read = |path: PathBuf| std::fs::read(&path).unwrap_or_else(|e| panic!("{path:?}: {e}"));
    // member-world.json pins the SRS the world was proved with.
    world.check_setup(&setup);
    let srs = |name: &str| read(setup.join(name));
    let pinned = |name: &str| {
        let bytes = read(world.dir.join(name));
        assert_eq!(
            sha(&bytes),
            world.manifest["files"][name]["sha256"].as_str().unwrap(),
            "{name}"
        );
        bytes
    };
    let (g1, g2) = (srs("g1.dat"), srs("g2.dat"));
    let (manifest, circuits, keys) = (
        pinned("manifest.json"),
        pinned("circuits.json"),
        pinned("keys.json"),
    );
    ExtensionArtifacts::authenticate(ArtifactBytes {
        manifest: &manifest,
        manifest_sha256: HEXLOWER
            .decode(
                world.manifest["manifestSha256"]
                    .as_str()
                    .unwrap()
                    .as_bytes(),
            )
            .unwrap()
            .try_into()
            .unwrap(),
        circuit: &circuits,
        keys: &keys,
        srs_g1: &g1,
        srs_g2: &g2,
    })
    .unwrap()
}

/// The capture's fixture Policy (key seed [1; 32], active 100 s before NOW), which signs the
/// grants of the replayed requests exactly as the producing issuer did.
struct Grants {
    signer: csgn::Signer,
    issued_at: u64,
}
impl Grants {
    fn new(now: u64) -> Self {
        let issued_at = now - 100;
        Self {
            signer: csgn::Signer::new(
                "example",
                csgn::SecretKey::from_seed(&mut [1; 32]),
                issued_at,
                30 * 86_400,
            )
            .unwrap(),
            issued_at,
        }
    }
    fn trust(&self) -> AdmissionTrust {
        AdmissionTrust {
            community_id: "example".into(),
            policy_digest: B64.encode(&[3; 32]),
            policy_keys: self.signer.key_ring().clone(),
        }
    }
    /// The member's grant and device authorization for the device that signed `chat`.
    fn member(
        &mut self,
        member: &Value,
        chat: &str,
        until: u64,
    ) -> ([u8; 48], AdmissionGrant, DeviceAuthorization) {
        let pseudonym: [u8; 48] = HEXLOWER
            .decode(member["pseudonym"].as_str().unwrap().as_bytes())
            .unwrap()
            .try_into()
            .unwrap();
        let member_id = B64.encode(&Sha256::digest(pseudonym));
        let mut grant = AdmissionGrant {
            version: 3,
            issuer_key_id: policy_key_id(
                &SigningKey::from_bytes(&[1; 32]).verifying_key().to_bytes(),
            ),
            community_id: "example".into(),
            member_id: member_id.clone(),
            pseudonym: HEXLOWER.encode(&pseudonym),
            chat_public_key: chat.into(),
            policy_digest: B64.encode(&[3; 32]),
            policy_epoch: 1,
            passport_policy_digest: B64.encode(&[10; 32]),
            issued_at: self.issued_at,
            expires_at: until,
            signature: String::new(),
        };
        grant.signature = B64.encode(
            &self
                .signer
                .sign(
                    csgn::Kind::Credential,
                    &admission_bytes(&grant).unwrap(),
                    self.issued_at,
                    until,
                )
                .unwrap(),
        );
        // The capture's member roots are the fixture seeds [member; 32].
        let root = SigningKey::from_bytes(
            &[u8::try_from(member["member"].as_u64().unwrap()).unwrap(); 32],
        );
        let mut authorization = DeviceAuthorization {
            version: 1,
            community_id: "example".into(),
            member_id,
            root_public_key: B64.encode(&root.verifying_key().to_bytes()),
            device_public_key: chat.into(),
            issued_at: self.issued_at,
            expires_at: until,
            signature: String::new(),
        };
        authorization.signature = B64.encode(
            &root
                .sign(&device_authorization_bytes(&authorization).unwrap())
                .to_bytes(),
        );
        (pseudonym, grant, authorization)
    }
}

/// Always current, every device in the lineage: the host authority of a replay.
struct Current;
impl cmty::cgts::cblc::storage::CommitAuthority for Current {
    fn check(&self, _: u64) -> std::result::Result<(), cmty::cgts::cblc::Error> {
        Ok(())
    }
    fn boundary_crossed(
        &self,
        _: u64,
        _: u64,
    ) -> std::result::Result<bool, cmty::cgts::cblc::Error> {
        Ok(false)
    }
    fn lineage(&self) -> Option<&dyn cmty::cgts::cblc::current_device::CurrentLineage> {
        Some(&Current)
    }
}
impl cmty::cgts::cblc::current_device::CurrentLineage for Current {
    fn is_current(&self, _: &[u8; 32]) -> bool {
        true
    }
}

/// The capture's own ledger on `store`: its policy, extension, activation, admitted enrollment root
/// and certificate issuer, still empty (no member, no settlement).
pub(super) fn world_ledger(
    world: &MemberWorld,
    trust: AdmissionTrust,
    store: MemoryStore,
) -> AccountLedger<NativeAccountVerifier> {
    let options = NativeVerifierOptions {
        executable: std::env::var_os("CBLC_BB")
            .expect("member world tests require the maintained native worker")
            .into(),
        timeout: Duration::from_secs(180),
        maximum_parallel: 1,
        max_proof_bytes: EXTENSION_PROOF_BYTES,
        threads: 1,
        memory_megabytes: 8192,
    };
    let activation = &world.activation["activation"];
    let mut ledger = AccountLedger::with_store(
        store,
        trust,
        serde_json::from_value(world.ledger_policy.clone()).unwrap(),
        super::enrollment::native::verifier(),
        SigningKey::from_bytes(&[9; 32]),
    )
    .unwrap()
    .with_extensions(
        serde_json::from_value(world.manifest["extension"].clone()).unwrap(),
        NativeExtensionVerifier::new(options.clone(), options, artifacts(world)).unwrap(),
        ExtensionLimits {
            global_burst: 1000,
            subject_burst: 500,
            replenish: Duration::from_secs(1),
            maximum_keys: NonZeroUsize::new(32).unwrap(),
        },
        ExtensionActivation {
            account: serde_json::from_value(activation["account"].clone()).unwrap(),
            proof: HEXLOWER
                .decode(activation["proof"].as_str().unwrap().as_bytes())
                .unwrap(),
        },
    )
    .unwrap();
    // The trusted host admits the capture's enrollment root (the real enrollment flow cannot
    // reproduce it) and records the fixture certificate issuer the proofs name.
    let enrollment = &world.world["enrollment"];
    ledger
        .admit_checkpoint(
            enrollment["slot"].as_u64().unwrap(),
            serde_json::from_value(enrollment["root"].clone()).unwrap(),
        )
        .unwrap();
    ledger
        .record_certificate_issuer(
            [0x1d; 32],
            cssr::certificate::CertificateIssuer::new(&[3; 32])
                .unwrap()
                .public_key(),
            1,
        )
        .unwrap();
    ledger
}

type Live = Box<dyn Fn() -> u64 + Send>;
type Service = AccountService<NativeAccountVerifier, Live>;

/// The capture's own native owner. `settlement` installs daily settlement first (the ledger
/// takes it only while empty, as the producer did); `members` replays those genesis and, with
/// `recipients`, recipient requests at NOW. The service clock is the returned cell.
async fn world_owner_with(
    world: Arc<MemberWorld>,
    settlement: bool,
    members: Vec<usize>,
    recipients: bool,
) -> (
    Service,
    Arc<AtomicU64>,
    Grants,
    Option<cmbl::settlement::Epoch>,
) {
    let now = world.now();
    let clock = Arc::new(AtomicU64::new(now));
    let read = clock.clone();
    tokio::task::spawn_blocking(move || {
        let mut grants = Grants::new(now);
        let mut ledger = world_ledger(&world, grants.trust(), MemoryStore::default());
        let mut installed = None;
        if settlement {
            let key = Rsa::generate(3072).unwrap();
            let epoch = now / PERIOD;
            let config: SettlementConfig = serde_json::from_value(serde_json::json!({
                "epoch": {"purpose": "outcome-deposit-v1", "community": "example", "epoch": epoch,
                    "valid_from": epoch * PERIOD * 1000, "valid_until": (epoch + 1) * PERIOD * 1000,
                    "public_key_der": key.public_key_to_der().unwrap()},
                "policyEpoch": 1, "periodSeconds": PERIOD, "quota": 4, "pendingCapacity": 16,
                "issuanceMembersCapacity": 16, "roomEpochs": []
            }))
            .unwrap();
            installed = Some(
                ledger
                    .activate_daily_settlement(
                        config,
                        &zeroize::Zeroizing::new(key.private_key_to_der().unwrap()),
                        INCARNATION.into(),
                        || now,
                    )
                    .unwrap(),
            );
        }
        let live = read.clone();
        let mut service: Service = AccountService::new(
            ledger,
            Box::new(move || live.load(Ordering::SeqCst)) as Live,
            16 * 1024 * 1024,
        )
        .unwrap()
        .with_extension_issuer(
            cssr::certificate::CertificateIssuer::new(&[3; 32]).unwrap(),
            [0x1d; 32],
        )
        .unwrap();
        for index in members {
            let member = &world.members()[index];
            let request: AccountRequest =
                serde_json::from_value(member["apply"]["request"].clone()).unwrap();
            let update: ExtendedUpdate =
                serde_json::from_value(member["genesis"]["update"].clone()).unwrap();
            let (pseudonym, grant, authorization) =
                grants.member(member, &request.chat_public_key, request.expires_at + 1000);
            let applied = service
                .handle_for_member_authorized(
                    &pseudonym,
                    AccountServiceRequest::ApplyExtended {
                        grant,
                        authorization,
                        request: Box::new(request),
                        update,
                    },
                    Arc::new(Current),
                )
                .unwrap();
            assert!(matches!(
                applied,
                AccountServiceResponse::ApplyExtended { .. }
            ));
            if !recipients {
                continue;
            }
            let recipient = member["recipient"]["request"].clone();
            let (pseudonym, grant, authorization) = grants.member(
                member,
                recipient["chatPublicKey"].as_str().unwrap(),
                now + 1000,
            );
            let registered = service
                .handle_for_member_authorized(
                    &pseudonym,
                    AccountServiceRequest::RegisterRecordRecipient {
                        grant,
                        authorization,
                        request: serde_json::from_value(recipient).unwrap(),
                    },
                    Arc::new(Current),
                )
                .unwrap();
            assert!(matches!(
                registered,
                AccountServiceResponse::RecordRecipient { .. }
            ));
        }
        (service, read, grants, installed)
    })
    .await
    .unwrap()
}

/// [`world_owner_with`] replaying the members' recipient requests too.
async fn world_owner(
    world: Arc<MemberWorld>,
    settlement: bool,
    members: Vec<usize>,
) -> (
    Service,
    Arc<AtomicU64>,
    Grants,
    Option<cmbl::settlement::Epoch>,
) {
    world_owner_with(world, settlement, members, true).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_member_world_pin_spend_changes_the_pin_through_the_installed_native_owner() {
    let world = Arc::new(MemberWorld::load());
    let f = crate::support::fixture(EXPIRY, EXPIRY).await;
    let spend = &world.world["pinChange"];
    let subject = f.passport.pseudonym(&scope()).to_hex();
    assert_eq!(spend["change"]["member"], subject.as_str());
    assert_eq!(spend["change"]["community"], "example");
    // Historical reverification needs no replayed account, only the same activated owner.
    let (service, clock, _, _) = world_owner(world.clone(), false, Vec::new()).await;
    let accepted = world.pin_spend["acceptance"]["acceptedAt"]
        .as_u64()
        .unwrap();
    clock.store(accepted + 1, Ordering::SeqCst);
    let engine = f.engine.with_account_service(service).await.ok().unwrap();
    let field = spend["change"]["field"].as_str().unwrap();
    let expected = engine
        .membership()
        .get_pin(&f.auth.authentication, field)
        .await
        .unwrap()
        .unwrap();
    let replacement = cmbr::PinV2::seal(
        &cpns::FingerprintContext {
            community: "example",
            member: &subject,
            field,
        },
        b"false",
        &cpns::Salt::from_bytes(vec![11; 32]).unwrap(),
    );
    let evidence = std::fs::read(world.dir.join("pin-spend.json")).unwrap();
    let changed = engine
        .change_pin(
            &f.auth.authentication,
            PinChange {
                field,
                expected,
                replacement: &replacement,
                evidence: &evidence,
            },
            NOW + 100,
            || NOW + 1,
        )
        .await
        .unwrap();
    assert_eq!(changed.revision, expected.revision + 1);
    assert_eq!(
        engine
            .membership()
            .get_pin(&f.auth.authentication, field)
            .await
            .unwrap(),
        Some(changed)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_member_world_frontier_publishes_a_record_epoch() {
    let world = Arc::new(MemberWorld::load());
    let f = crate::support::fixture(EXPIRY, EXPIRY).await;
    let mut rules = f.rules.clone();
    crbk::RecordEpochSettings::define(&mut rules, RECORD_KEY).unwrap();
    rules
        .set_community(RECORD_KEY, Some(serde_json::json!(PERIOD)))
        .unwrap();
    f.engine
        .policy()
        .lock()
        .await
        .schedule_rules(
            Some(1),
            crbk::Change {
                rulebook: rules,
                announced_at: NOW as i64,
                effective_at: (NOW + 1) as i64,
                notice_seconds: 0,
                policy_epoch: 2,
            },
        )
        .await
        .unwrap();
    // The passport member's genesis and recipient form the frontier of the epoch.
    let (service, clock, _, _) = world_owner(world.clone(), false, vec![1]).await;
    clock.store(NOW + 1, Ordering::SeqCst);
    let engine = f.engine.with_account_service(service).await.ok().unwrap();
    let published = engine
        .publish_account_record(RECORD_KEY, || NOW + 1)
        .await
        .unwrap();
    let descriptor = published.record.descriptor();
    assert_eq!(descriptor.leaf_count, 1);
    assert_eq!(descriptor.epoch, (NOW + 1) / PERIOD);
    assert!(published.feed.balance.is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn material_after_a_record_period_change_refuses_the_older_epoch_length() {
    let world = Arc::new(MemberWorld::load());
    let mut f = crate::support::fixture(EXPIRY, EXPIRY).await;
    let mut rules = f.rules.clone();
    crbk::RecordEpochSettings::define(&mut rules, RECORD_KEY).unwrap();
    let schedule = |rules: &crbk::Rulebook, effective: u64, epoch| crbk::Change {
        rulebook: rules.clone(),
        announced_at: NOW as i64,
        effective_at: effective as i64,
        notice_seconds: 0,
        policy_epoch: epoch,
    };
    rules
        .set_community(RECORD_KEY, Some(serde_json::json!(PERIOD)))
        .unwrap();
    let first = schedule(&rules, NOW + 1, 2);
    f.engine
        .policy()
        .lock()
        .await
        .schedule_rules(Some(1), first)
        .await
        .unwrap();
    let (service, clock, _, _) = world_owner(world.clone(), false, vec![1]).await;
    clock.store(NOW + 1, Ordering::SeqCst);
    f.engine = f.engine.with_account_service(service).await.ok().unwrap();
    let published = f
        .engine
        .publish_account_record(RECORD_KEY, || NOW + 1)
        .await
        .unwrap();
    assert_eq!(
        published.record.descriptor().expires_at - published.record.descriptor().starts_at,
        PERIOD
    );
    // While the period is unchanged, material carries that epoch and publishes.
    clock.store(NOW + 5, Ordering::SeqCst);
    let feed = f
        .engine
        .publish_account_material(RECORD_KEY, || NOW + 5)
        .await
        .unwrap();
    assert!(feed.balance.is_some());
    // A legitimate rules revision doubles the record period. The owner's material still names
    // the published epoch, whose length is the old period: the publication is uncertain.
    rules
        .set_community(RECORD_KEY, Some(serde_json::json!(2 * PERIOD)))
        .unwrap();
    let second = schedule(&rules, NOW + 10, 3);
    f.engine
        .policy()
        .lock()
        .await
        .schedule_rules(Some(2), second)
        .await
        .unwrap();
    clock.store(NOW + 20, Ordering::SeqCst);
    assert!(matches!(
        f.engine
            .publish_account_material(RECORD_KEY, || NOW + 20)
            .await,
        Err(Error::Reconcile)
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_member_world_deposit_stages_under_daily_settlement() {
    let world = Arc::new(MemberWorld::load());
    let f = crate::support::fixture(EXPIRY, EXPIRY).await;
    let deposit = &world.world["deposit"];
    let punisher = deposit["punisher"].as_u64().unwrap() as usize;
    let sender = deposit["sender"].as_u64().unwrap() as usize;
    let staged_at = deposit["stagedAt"].as_u64().unwrap();
    // Daily settlement on the empty owner, then two accounts: the punisher's pass needs one,
    // and a deposit stages only for a recipient (the contact's sender) that holds one.
    let (mut service, clock, mut grants, epoch) =
        world_owner(world.clone(), true, vec![punisher, sender]).await;
    let epoch = epoch.unwrap();
    clock.store(staged_at, Ordering::SeqCst);
    let fact: Deposit = serde_json::from_value(deposit["deposit"].clone()).unwrap();
    let proof = HEXLOWER
        .decode(deposit["proof"].as_str().unwrap().as_bytes())
        .unwrap();
    let digest = deposit_digest(&fact).unwrap();
    // The host's own pass and token for this exact deposit, under its settlement key.
    let member = world.members()[punisher].clone();
    let chat = member["recipient"]["request"]["chatPublicKey"]
        .as_str()
        .unwrap()
        .to_owned();
    let (pseudonym, grant, authorization) = grants.member(&member, &chat, staged_at + 1000);

    let prepared = cmbl::settlement::PreparedToken::new(&epoch, digest, staged_at * 1000).unwrap();
    let mut request = SettlementPassRequest {
        community: Sha256::digest(b"example").into(),
        owner: Sha256::digest(pseudonym).into(),
        operation: [5; 16],
        blind: prepared.request(),
        issued_at: staged_at,
        expires_at: (staged_at + 10).min(epoch.valid_until / 1000),
        signature: String::new(),
    };
    let device = SigningKey::from_bytes(&[2; 32]);
    assert_eq!(B64.encode(&device.verifying_key().to_bytes()), chat);
    request.signature = B64.encode(
        &device
            .sign(&settlement_pass_request_bytes(&request).unwrap())
            .to_bytes(),
    );
    let AccountServiceResponse::SettlementPass { pass } = service
        .handle_for_member_authorized(
            &pseudonym,
            AccountServiceRequest::IssueSettlementPass {
                grant,
                authorization,
                request: request.clone(),
            },
            Arc::new(Current),
        )
        .unwrap()
    else {
        panic!("a settlement pass")
    };
    let client = prepared.finalize(&pass, staged_at * 1000).unwrap();
    let submission = SettlementSubmission {
        deposit: fact,
        proof,
        operation: request.operation,
        token_proof: client
            .prove(
                &cmbl::settlement::Request {
                    deposit: digest,
                    operation: request.operation,
                },
                INCARNATION,
                staged_at * 1000,
            )
            .unwrap(),
    };
    let engine = f.engine.with_account_service(service).await.ok().unwrap();
    let status = engine
        .stage_account_settlement(submission.clone())
        .await
        .unwrap();
    assert!(matches!(status, SettlementStatus::Staged(_)));
    // An exact retry returns the same durable status.
    assert_eq!(
        engine.stage_account_settlement(submission).await.unwrap(),
        status
    );
}

/// One pin change of the member world through the installed native owner, with the trusted
/// host clock `clock`, the session ending at `until` and `before` run on the engine just before.
async fn world_pin_change(
    clock: impl Fn() -> u64 + Send + Sync,
    until: u64,
    membership_clock: Option<i64>,
    schedule: bool,
) -> (cmty::Result<cmbr::Pin>, cmbr::Pin, cmbr::Pin) {
    let world = Arc::new(MemberWorld::load());
    let f = crate::support::fixture(EXPIRY, EXPIRY).await;
    let spend = &world.world["pinChange"];
    let subject = f.passport.pseudonym(&scope()).to_hex();
    let (service, owner_clock, _, _) = world_owner(world.clone(), false, Vec::new()).await;
    let accepted = world.pin_spend["acceptance"]["acceptedAt"]
        .as_u64()
        .unwrap();
    owner_clock.store(accepted + 1, Ordering::SeqCst);
    let engine = f.engine.with_account_service(service).await.ok().unwrap();
    let field = spend["change"]["field"].as_str().unwrap();
    let expected = engine
        .membership()
        .get_pin(&f.auth.authentication, field)
        .await
        .unwrap()
        .unwrap();
    let replacement = cmbr::PinV2::seal(
        &cpns::FingerprintContext {
            community: "example",
            member: &subject,
            field,
        },
        b"false",
        &cpns::Salt::from_bytes(vec![11; 32]).unwrap(),
    );
    let evidence = std::fs::read(world.dir.join("pin-spend.json")).unwrap();
    if schedule {
        let mut rules = f.rules.clone();
        crbk::RecordEpochSettings::define(&mut rules, "record/window").unwrap();
        engine
            .policy()
            .lock()
            .await
            .schedule_rules(
                Some(1),
                crbk::Change {
                    rulebook: rules,
                    announced_at: NOW as i64,
                    effective_at: (NOW + 50) as i64,
                    notice_seconds: 0,
                    policy_epoch: 2,
                },
            )
            .await
            .unwrap();
    }
    if let Some(reads) = membership_clock {
        f.clock
            .0
            .store(crate::support::jump_after(reads), Ordering::SeqCst);
    }
    let result = engine
        .change_pin(
            &f.auth.authentication,
            PinChange {
                field,
                expected,
                replacement: &replacement,
                evidence: &evidence,
            },
            until,
            clock,
        )
        .await;
    // The read-back reads the pin store itself, independent of any membership clock.
    let stored = cpns::server::Store::get(
        &cpns::server::libsql::LibsqlStore::new(&f.db, "example").unwrap(),
        &subject,
        field,
    )
    .await
    .unwrap()
    .unwrap();
    (result, expected, stored)
}

/// The trusted host clock: `reads` reads at `NOW + 1`, then `later`.
fn clock_after(reads: u64, later: u64) -> impl Fn() -> u64 + Send + Sync {
    let ticks = AtomicU64::new(0);
    move || {
        if ticks.fetch_add(1, Ordering::SeqCst) < reads {
            NOW + 1
        } else {
            later
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pin_change_whose_policy_or_deadline_moves_inside_it_is_refused_or_uncertain() {
    // A scheduled rulebook activating while the owner verifies: Policy changed, nothing
    // committed by the membership.
    let (result, expected, stored) =
        world_pin_change(clock_after(5, NOW + 60), NOW + 200, None, true).await;
    assert_eq!(result, Err(Error::Policy));
    assert_eq!(stored, expected);
    // The session ends right after the owner's answer, before the membership commit.
    let (result, expected, stored) =
        world_pin_change(clock_after(6, NOW + 100), NOW + 100, None, false).await;
    assert_eq!(result, Err(Error::Time));
    assert_eq!(stored, expected);
    // The session ends right after the membership commit: the pin may have changed.
    let (result, expected, stored) =
        world_pin_change(clock_after(7, NOW + 100), NOW + 100, None, false).await;
    assert_eq!(result, Err(Error::Reconcile));
    // The outcome is already applied: the client's read-back finds the new pin.
    assert_eq!(stored.revision, expected.revision + 1);
    assert_ne!(stored.fingerprint, expected.fingerprint);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_membership_clock_crossing_the_cut_inside_a_pin_change_is_uncertain() {
    // Early crossings are certain membership refusals (the membership refuses to prepare);
    // the crossing inside the committing step is uncertain: the pin may have changed.
    for reads in [1, 7] {
        let (result, expected, stored) =
            world_pin_change(|| NOW + 1, NOW + 100, Some(reads), false).await;
        assert_eq!(result.map(|_| ()), Err(Error::Membership));
        // Refused before the commit: the pin is unchanged.
        assert_eq!(stored, expected);
    }
    let (result, expected, stored) = world_pin_change(|| NOW + 1, NOW + 100, Some(8), false).await;
    assert_eq!(result.map(|_| ()), Err(Error::Reconcile));
    // Uncertain, and in fact committed: the read-back finds the new pin.
    assert_eq!(stored.revision, expected.revision + 1);
    assert_ne!(stored.fingerprint, expected.fingerprint);
}

/// The fixture member (the capture's ownerIndex 1) on the door, signing with the door's own
/// device (seed 13, the only key its passkey holds): the member's root authorizes that device,
/// and the capture's grant carries the door's policy epoch and passport policy digest,
/// re-signed by the same policy key (seed 1, the door's).
fn door_member(
    grants: &mut Grants,
    member: &Value,
    policy_epoch: u64,
    until: u64,
) -> (AdmissionGrant, DeviceAuthorization, SigningKey) {
    let device = SigningKey::from_bytes(&[13; 32]);
    let chat = B64.encode(&DEVICES[0]);
    let (_, mut grant, authorization) = grants.member(member, &chat, until);
    grant.policy_epoch = policy_epoch;
    grant.passport_policy_digest = B64.encode(&config(EXPIRY, EXPIRY).passport.digest());
    grant.signature = B64.encode(
        &grants
            .signer
            .sign(
                csgn::Kind::Credential,
                &admission_bytes(&grant).unwrap(),
                grants.issued_at,
                until,
            )
            .unwrap(),
    );
    (grant, authorization, device)
}

fn world_owner_key(member: &Value) -> [u8; 32] {
    serde_json::from_value(member["owner"].clone()).unwrap()
}

fn status_request(
    owner: [u8; 32],
    grant: &AdmissionGrant,
    authorization: &DeviceAuthorization,
    device: &SigningKey,
) -> AccountServiceRequest {
    let mut request = AccountStatusRequest {
        community: Sha256::digest(b"example").into(),
        owner,
        request_id: None,
        challenge: [5; 32],
        chat_public_key: grant.chat_public_key.clone(),
        issued_at: NOW,
        expires_at: NOW + 60,
        signature: String::new(),
    };
    request.signature = B64.encode(
        &device
            .sign(&account_status_bytes(&request).unwrap())
            .to_bytes(),
    );
    AccountServiceRequest::Status {
        grant: grant.clone(),
        authorization: authorization.clone(),
        request,
    }
}

fn recipient_request(
    owner: [u8; 32],
    recipient_key: [u8; 32],
    lineage_epoch: u64,
    grant: &AdmissionGrant,
    authorization: &DeviceAuthorization,
    device: &SigningKey,
) -> AccountServiceRequest {
    let mut request = RecipientRequest {
        community: Sha256::digest(b"example").into(),
        owner,
        recipient_key,
        chat_public_key: grant.chat_public_key.clone(),
        lineage_epoch,
        issued_at: NOW,
        expires_at: NOW + 60,
        signature: String::new(),
    };
    request.signature = B64.encode(&device.sign(&recipient_bytes(&request).unwrap()).to_bytes());
    AccountServiceRequest::RegisterRecordRecipient {
        grant: grant.clone(),
        authorization: authorization.clone(),
        request,
    }
}

/// The world's native owner behind the fixture door, the member's door grant and device,
/// and the member's session.
async fn door_world(
    members: Vec<usize>,
    recipients: bool,
) -> (
    Arc<MemberWorld>,
    crate::support::Engine<cmty::storage::LibsqlStorage>,
    Arc<ckyh::Authentication>,
    Arc<dyn AccountSession>,
    (AdmissionGrant, DeviceAuthorization, SigningKey),
) {
    let world = Arc::new(MemberWorld::load());
    let mut f = crate::support::fixture(EXPIRY, EXPIRY).await;
    // The member is admitted: an ordinary credential, no account grant.
    let Outcome::Issued(_) = f.issue().await else {
        panic!("an admitted member")
    };
    let (service, _, mut grants, _) =
        world_owner_with(world.clone(), false, members, recipients).await;
    let engine = f.engine.with_account_service(service).await.ok().unwrap();
    let epoch = engine
        .policy()
        .lock()
        .await
        .verified_settings(NOW)
        .await
        .unwrap()
        .settings()
        .policy_epoch;
    let member = door_member(&mut grants, &world.members()[1], epoch, NOW + 1000);
    let auth = Arc::new(f.auth.authentication.clone());
    let session: Arc<dyn AccountSession> = Arc::new(super::Session(f.clock.clone()));
    (world, engine, auth, session, member)
}

/// A Status naming another member's existing account fails the ledger's root check: a
/// read-only, deterministic refusal (Gate, cvld `refused`), never an unknown outcome.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_status_naming_another_members_account_is_a_certain_refusal() {
    let (world, engine, auth, session, (grant, authorization, device)) =
        door_world(vec![0, 1], true).await;
    let members = world.members();
    // The member's own account answers through the door.
    let own = status_request(
        world_owner_key(&members[1]),
        &grant,
        &authorization,
        &device,
    );
    engine
        .account(auth.clone(), own, NOW, session.clone())
        .await
        .unwrap();
    let foreign = status_request(
        world_owner_key(&members[0]),
        &grant,
        &authorization,
        &device,
    );
    assert_eq!(
        engine
            .account(auth, foreign, NOW, session)
            .await
            .map(|_| ()),
        Err(Error::Gate)
    );
}

/// A recipient request whose device signature is damaged is refused before the ledger's
/// transaction: a certain refusal (Gate). Nothing was written: the genuine request for
/// ANOTHER key at the same lineage epoch then registers (a written damaged key would make it
/// a Replay).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_damaged_recipient_signature_is_a_certain_refusal_and_writes_nothing() {
    let (world, engine, auth, session, (grant, authorization, device)) =
        door_world(vec![1], false).await;
    let owner = world_owner_key(&world.members()[1]);
    let mut damaged = recipient_request(owner, [41; 32], 1, &grant, &authorization, &device);
    let AccountServiceRequest::RegisterRecordRecipient { request, .. } = &mut damaged else {
        unreachable!()
    };
    request.signature = B64.encode(&[7; 64]);
    assert_eq!(
        engine
            .account(auth.clone(), damaged, NOW, session.clone())
            .await
            .map(|_| ()),
        Err(Error::Gate)
    );
    let genuine = recipient_request(owner, [42; 32], 1, &grant, &authorization, &device);
    assert!(matches!(
        engine.account(auth, genuine, NOW, session).await,
        Ok(AccountServiceResponse::RecordRecipient { .. })
    ));
}

/// Pin: a correctly signed recipient request for ANOTHER key at no newer lineage epoch than
/// the registered one is a Replay. For a write that may follow the member's own committed
/// request, so it stays an unknown outcome (Reconcile).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_recipient_replay_stays_an_unknown_outcome() {
    let (world, engine, auth, session, (grant, authorization, device)) =
        door_world(vec![1], true).await;
    let member = &world.members()[1];
    let registered: RecipientRequest =
        serde_json::from_value(member["recipient"]["request"].clone()).unwrap();
    assert_ne!(registered.recipient_key, [43; 32]);
    let another = recipient_request(
        world_owner_key(member),
        [43; 32],
        registered.lineage_epoch,
        &grant,
        &authorization,
        &device,
    );
    assert_eq!(
        engine
            .account(auth, another, NOW, session)
            .await
            .map(|_| ()),
        Err(Error::Reconcile)
    );
}

/// Pin: ApplyExtended certifies after its commit, so even a refusal the ledger makes before it
/// (here the request's device is not the grant's) keeps today's unknown outcome (Reconcile).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_apply_extended_refusal_keeps_its_unknown_outcome() {
    let (world, engine, auth, session, (grant, authorization, _)) =
        door_world(Vec::new(), false).await;
    let member = &world.members()[1];
    let genesis: AccountRequest =
        serde_json::from_value(member["apply"]["request"].clone()).unwrap();
    assert_ne!(genesis.chat_public_key, grant.chat_public_key);
    let extended = AccountServiceRequest::ApplyExtended {
        grant,
        authorization,
        request: Box::new(genesis),
        update: serde_json::from_value(member["genesis"]["update"].clone()).unwrap(),
    };
    assert_eq!(
        engine
            .account(auth, extended, NOW, session)
            .await
            .map(|_| ()),
        Err(Error::Reconcile)
    );
}
