// Each test binary uses a different subset of the shared fixtures.
#![allow(dead_code)]
use std::sync::{
    Arc,
    atomic::{AtomicI64, Ordering},
};

use cmty::{
    adapters::SharedRulebook,
    storage::{self, Storage},
    *,
};
use cpsd::{
    rand::{SeedableRng, rngs::StdRng},
    *,
};
use ed25519_dalek::{Signer, SigningKey};
pub mod softtoken;
pub use softtoken::SoftwareToken;

mod creation;
pub mod member_world;
// Each test binary uses a different subset of the shared fixtures.
#[allow(unused_imports)]
pub use creation::{Session, bootstrap, bootstrap_with, creation_invitation};

pub const NOW: u64 = 1_800_000_000 / 86_400 * 86_400;
pub const EXPIRY: u64 = NOW + 90 * 86_400;
pub const USER: ckyh::Uuid = ckyh::Uuid::from_u128(1);
pub const ORIGIN: &str = "https://members.example.org";
// Ed25519 public key of the fixture seed [13; 32], checked at setup below.
pub const DEVICES: [[u8; 32]; 1] = [[
    145, 162, 138, 11, 116, 56, 21, 147, 164, 217, 70, 149, 121, 32, 137, 38, 175, 200, 173, 130,
    200, 131, 155, 118, 68, 53, 155, 158, 186, 154, 75, 58,
]];

pub fn scope() -> CommunityId {
    CommunityId::new("example").unwrap()
}

#[derive(Clone)]
pub struct Clock(pub Arc<AtomicI64>);
/// A clock holding `-n` reads `NOW` for `n - 1` more reads and then jumps `CLOCK_JUMP`
/// seconds ahead for good: the trusted clock crossing a deadline inside one
/// owner operation, as the settlement tests do with their own hook.
pub const CLOCK_JUMP: i64 = 10 * 365 * 86_400;
pub fn jump_after(reads: i64) -> i64 {
    -reads
}
impl clbs::Clock for Clock {
    fn now(&self) -> clbs::Result<i64> {
        let value = self.0.load(Ordering::SeqCst);
        if value < 0 {
            if value < -1 {
                self.0.store(value + 1, Ordering::SeqCst);
                return Ok(NOW as i64);
            }
            self.0.store(NOW as i64 + CLOCK_JUMP, Ordering::SeqCst);
            return Ok(NOW as i64 + CLOCK_JUMP);
        }
        Ok(value)
    }
}

// Real signature verification at the external qualified-authority boundary.
#[derive(Clone)]
pub struct Authority;
impl clbs::Verifier for Authority {
    async fn verify_legal(&self, order: &clbs::SignedOrder) -> clbs::Result<()> {
        let signature =
            ed25519_dalek::Signature::from_slice(&order.proof).map_err(|_| clbs::Error::Denied)?;
        SigningKey::from_bytes(&[7; 32])
            .verifying_key()
            .verify_strict(&order.order.signing_payload()?, &signature)
            .map_err(|_| clbs::Error::Denied)
    }
    async fn verify_self_ban(&self, _: &clbs::SignedOrder) -> clbs::Result<()> {
        Err(clbs::Error::Denied)
    }
}

// Development-only provider; production exports no always-pass gate.
pub struct DevelopmentGate {
    pub until: i64,
    pub transient: bool,
    pub fail: bool,
}
impl cgts::Gate for DevelopmentGate {
    type Input = ();
    fn descriptor(&self) -> cgts::Descriptor {
        cgts::Descriptor {
            gate: "dev-test".into(),
            provider: "test-only".into(),
            level: crbk::GateLevel::Community,
            steps: vec![cgts::Step {
                id: "fixture".into(),
                description: "Synthetic fixture".into(),
                input: "unit".into(),
            }],
        }
    }
    async fn verify(&self, _: cgts::Context<'_>, _: &()) -> cgts::Result<cgts::Proof> {
        if self.fail {
            return Err(cgts::Error::Refused);
        }
        Ok(if self.transient {
            cgts::Proof::transient(self.until)
        } else {
            cgts::Proof::retained(self.until)
        })
    }
}

type Members = cmbr::Membership<cmbr::LibsqlStorage, Authority, Clock>;
type Gates = cgts::Gatekeeper<
    cgts::LibsqlStore,
    cgts::LegalGate<cgts::legal_storage::LibsqlStore, Authority>,
>;
pub type Rules = SharedRulebook<crbk::LibsqlStore>;
pub type Policies = cplc::Policy<Rules, cplc::LibsqlStore, csgn::LibsqlStore>;
pub type Legal = cgts::LegalGate<cgts::legal_storage::LibsqlStore, Authority>;
pub type EngineWith<S, A> = Community<
    S,
    cmbr::LibsqlStorage,
    Authority,
    Clock,
    cgts::LibsqlStore,
    A,
    Rules,
    cplc::LibsqlStore,
    csgn::LibsqlStore,
>;
pub type Engine<S> = EngineWith<S, Legal>;

pub struct Fixture<S: Storage> {
    pub engine: Engine<S>,
    pub passport: Passport,
    pub rng: StdRng,
    pub db: crlt::Db,
    pub auth: cmbr::Login,
    pub session: Session,
    pub clock: Clock,
    pub credential_id: ckyh::CredentialID,
    pub rules: crbk::Rulebook,
    pub fingerprint: [u8; 32],
    pub config_until: u64,
    pub directory: tempfile::TempDir,
}

pub async fn open(url: &str, token: &str) -> crlt::Db {
    let mut config = crlt::Config::new(url, token);
    // Final authority reads use a second connection while the owner retains
    // the original write transaction. A one-connection pool must refuse.
    config.max_connections = 2;
    let db = crlt::Db::open(config).await.unwrap();
    let mut schemas = cmbr::SCHEMAS.to_vec();
    schemas.extend([
        ("cgts", cgts::SCHEMA),
        ("crbk", crbk::SCHEMA),
        ("cplc", cplc::SCHEMA),
        ("csgn", csgn::SCHEMA),
        ("cpsd", storage::SCHEMA),
        ("cmbr-device-keys", cmbr::DEVICE_KEYS_SCHEMA),
        ("cmbr-device-registry", cmbr::DEVICE_REGISTRY_SCHEMA),
        ("cmbr-device-pairing", cmbr::DEVICE_PAIRING_SCHEMA),
        ("cmbr-device-class", cmbr::DEVICE_CLASS_SCHEMA),
        ("cmbr-creation", cmbr::CREATION_SCHEMA),
        // Test-only tail matching production: order scope (P4b).
        ("clbs-scope", cgts::legal_storage::SCOPE_SCHEMA),
    ]);
    let migrations: Vec<_> = schemas
        .iter()
        .enumerate()
        .map(|(i, (name, sql))| crlt::Migration::new(i as u32 + 1, name, sql))
        .collect();
    db.migrate(&migrations).await.unwrap();
    assert_eq!(db.migrate(&migrations).await.unwrap(), 0);
    db
}

pub fn members(db: &crlt::Db, clock: Clock) -> Members {
    members_in(db, clock, "example")
}

pub fn members_in(db: &crlt::Db, clock: Clock, community: &str) -> Members {
    cmbr::Membership::new(
        db,
        cmbr::LibsqlStorage::new(db, community).unwrap(),
        cmbr::Config {
            pending_days: 2,
            lease_months: 12,
            membership_action: ADMISSION_ACTION.into(),
            release_period: crgs::ReleasePeriod::default(),
            rp_id: "members.example.org".into(),
            origins: vec![ckyh::Url::parse(ORIGIN).unwrap()],
        },
        Authority,
        clock,
    )
    .unwrap()
}

pub fn gates(db: &crlt::Db) -> Gates {
    gates_in(db, "example")
}

pub fn gates_in(db: &crlt::Db, community: &str) -> Gates {
    cgts::Gatekeeper::new(
        cgts::LibsqlStore::new(db, community).unwrap(),
        cgts::LegalGate::new(
            cgts::legal_storage::LibsqlStore::new(db, community).unwrap(),
            Authority,
        ),
    )
    .unwrap()
}

pub fn config(expiry: u64, valid_until: u64) -> Config {
    Config {
        passport: PassportPolicy {
            epoch: 7,
            valid_until: expiry,
            gates: [GateId::new("global-test").unwrap()].into(),
        },
        valid_until,
        challenge_lifetime: 60,
    }
}

pub fn rulebook() -> crbk::Rulebook {
    let mut rules = crbk::Rulebook::default();
    for (level, name, provider) in [
        (crbk::GateLevel::Global, "global-test", PASSPORT_PROVIDER),
        (crbk::GateLevel::Community, "dev-test", "test-only"),
        // The founder's voucher step is enabled for every fixture community.
        (crbk::GateLevel::Community, "cvch", "local"),
    ] {
        for key in [
            crbk::gate_key(level, name),
            crbk::provider_key(level, name, provider),
        ] {
            rules
                .define(
                    key,
                    crbk::Setting {
                        value_type: crbk::SettingType::Boolean,
                        nullable: false,
                        default: true.into(),
                        bounds: crbk::Bounds::default(),
                        lowest_layer: crbk::Layer::Community,
                        kind: crbk::SettingKind::Technical,
                    },
                )
                .unwrap();
        }
    }
    rules
        .define(
            crbk::action_key(ADMISSION_ACTION),
            crbk::Setting {
                value_type: crbk::SettingType::Policy,
                nullable: true,
                default: serde_json::to_value(crbk::ActionPolicy {
                    all_of: vec![
                        crbk::Requirement {
                            gate: "global-test".into(),
                            level: crbk::GateLevel::Global,
                            provider: None,
                        },
                        crbk::Requirement {
                            gate: "dev-test".into(),
                            level: crbk::GateLevel::Community,
                            provider: None,
                        },
                    ],
                    ..Default::default()
                })
                .unwrap(),
                bounds: crbk::Bounds::default(),
                lowest_layer: crbk::Layer::Community,
                kind: crbk::SettingKind::Technical,
            },
        )
        .unwrap();
    rules
}

pub fn schema(version: u32) -> cplc::cshm::Schema {
    serde_json::from_value(serde_json::json!({ "community":"example", "version":version,
        "public":[{"id":"restricted-field","label":"Restricted field", "kind":{"type":"yes_no"},
        "required":false,"filterable":false,"change_preset":"stable","no_contact_details":false}], "private":[] })).unwrap()
}

pub async fn policies(db: &crlt::Db, rules: crbk::Rulebook) -> (Policies, Rules) {
    policies_in(db, rules, "example").await
}

pub async fn policies_in(
    db: &crlt::Db,
    rules: crbk::Rulebook,
    community: &str,
) -> (Policies, Rules) {
    policies_in_validity(db, rules, community, 86_400).await
}

pub async fn policies_in_validity(
    db: &crlt::Db,
    rules: crbk::Rulebook,
    community: &str,
    snapshot_validity: u64,
) -> (Policies, Rules) {
    let store = SharedRulebook::new(crbk::LibsqlStore::new(db.clone()));
    let signer = csgn::PersistentSigner::create(
        csgn::LibsqlStore::new(db.community(community).unwrap()),
        community,
        csgn::SecretKey::from_seed(&mut [1; 32]),
        NOW,
        ESTABLISHED_MEMBER_LIFETIME,
    )
    .await
    .unwrap();
    let mut policy = cplc::Policy::create(
        store.clone(),
        cplc::LibsqlStore::new(db, community).unwrap(),
        signer,
        cplc::Config {
            credential_action: ADMISSION_ACTION.into(),
            snapshot_validity,
        },
    )
    .await
    .unwrap();
    policy
        .schedule_rules(
            None,
            crbk::Change {
                rulebook: rules,
                announced_at: NOW as i64,
                effective_at: NOW as i64,
                notice_seconds: 0,
                policy_epoch: 1,
            },
        )
        .await
        .unwrap();
    let mut definition = schema(3);
    definition.community = community.into();
    policy.set_schema(definition).await.unwrap();
    (policy, store)
}

pub async fn passport(rng: &mut StdRng, expiry: u64) -> Passport {
    let gate = GateId::new("global-test").unwrap();
    let issuer = IssuerKey::generate(
        rng,
        KeyId::new("shared-issuer").unwrap(),
        vec![gate.clone()],
    )
    .unwrap();
    let secret = HolderSecret::generate(rng);
    blind_passport(rng, &issuer, &secret, gate, expiry, 7).await
}

pub async fn blind_passport(
    rng: &mut StdRng,
    issuer: &IssuerKey,
    secret: &HolderSecret,
    gate: GateId,
    expiry: u64,
    epoch: u64,
) -> Passport {
    let store = cpsd::MemoryStore::new(CommunityId::new("issuer").unwrap(), 10).unwrap();
    let auth = AuthenticatedIssuance::new([1; 32], [2; 32]);
    let challenge = issuance_challenge(rng, &store, issuer.public_key(), &auth, NOW + 60)
        .await
        .unwrap();
    let (request, pending) = request_issue(rng, secret, issuer.public_key(), &challenge).unwrap();
    let blind = issue_blind_once(
        rng,
        &store,
        issuer,
        &auth,
        &request,
        &challenge,
        &PassportAttributes::new(expiry, epoch).with_gate(gate, expiry),
        NOW,
    )
    .await
    .unwrap();
    pending.finish(&blind).unwrap()
}

pub async fn fixture(expiry: u64, valid_until: u64) -> Fixture<storage::LibsqlStorage> {
    fixture_with(expiry, valid_until, |db| {
        storage::LibsqlStorage::new(db, scope(), 32).unwrap()
    })
    .await
}

pub async fn fixture_with<S: Storage>(
    expiry: u64,
    valid_until: u64,
    storage: impl FnOnce(&crlt::Db) -> S,
) -> Fixture<S> {
    fixture_with_identity(expiry, valid_until, storage, None, 7).await
}

pub async fn fixture_with_identity<S: Storage>(
    expiry: u64,
    valid_until: u64,
    storage: impl FnOnce(&crlt::Db) -> S,
    identity: Option<Passport>,
    epoch: u64,
) -> Fixture<S> {
    fixture_with_validity(expiry, valid_until, storage, identity, epoch, 86_400).await
}

/// A fixture whose Policy signs snapshots valid for `snapshot_validity` seconds.
pub async fn fixture_with_validity<S: Storage>(
    expiry: u64,
    valid_until: u64,
    storage: impl FnOnce(&crlt::Db) -> S,
    identity: Option<Passport>,
    epoch: u64,
    snapshot_validity: u64,
) -> Fixture<S> {
    let directory = tempfile::tempdir().unwrap();
    let db = open(
        &format!("file://{}", directory.path().join("community.db").display()),
        "",
    )
    .await;
    let clock = Clock(Arc::new(AtomicI64::new(NOW as i64)));
    let mut rng = StdRng::seed_from_u64(42);
    let passport = match identity {
        Some(passport) => passport,
        None => passport(&mut rng, expiry).await,
    };
    // The original target passport and its deterministic holder remain intact.
    // A separate, explicitly trusted fixture issuer creates the real first Root.
    let mut root_rng = StdRng::seed_from_u64(4242);
    let root_gate = GateId::new("global-test").unwrap();
    let root_issuer = IssuerKey::generate(
        &mut root_rng,
        KeyId::new("fixture-root-issuer").unwrap(),
        vec![root_gate.clone()],
    )
    .unwrap();
    let root_secret = HolderSecret::generate(&mut root_rng);
    let root_passport = blind_passport(
        &mut root_rng,
        &root_issuer,
        &root_secret,
        root_gate,
        expiry,
        epoch,
    )
    .await;
    let rules = rulebook();
    let (policy, _) = policies_in_validity(&db, rules.clone(), "example", snapshot_validity).await;
    let mut configuration = config(expiry, valid_until);
    configuration.passport.epoch = epoch;
    let engine = Community::new(
        storage(&db),
        vec![passport.issuer().clone(), root_issuer.public_key().clone()],
        Parts {
            membership: members(&db, clock.clone()),
            gates: gates(&db),
            policy,
        },
        configuration,
    )
    .unwrap();
    bootstrap(&engine, &root_passport, &mut root_rng, NOW).await;
    let challenge = engine.begin(&mut rng, NOW).await.unwrap();
    let presentation = present(&engine, &passport, &mut rng, &challenge, NOW).await;
    let verified = engine
        .verify(&mut rng, &challenge, &presentation, NOW)
        .await
        .unwrap();
    assert_eq!(verified.member_id(), passport.pseudonym(&scope()).to_hex());
    let (request, pending) = engine
        .begin_registration(verified, USER, NOW)
        .await
        .unwrap();
    let mut device = SoftwareToken::new(true).unwrap().0;
    let response = device
        .perform_register(
            ckyh::Url::parse(ORIGIN).unwrap(),
            {
                // SoftwareToken is a legacy non-resident fixture.
                let mut options = request.public_key;
                options
                    .authenticator_selection
                    .as_mut()
                    .unwrap()
                    .require_resident_key = false;
                options
            },
            300_000,
        )
        .unwrap();
    let credential_id: ckyh::CredentialID = response.raw_id.clone().into();
    engine
        .membership()
        .finish_registration(pending, response.into())
        .await
        .unwrap();
    let (request, pending) = engine
        .membership()
        .begin_login(USER, credential_id.clone())
        .await
        .unwrap();
    let response = device
        .perform_auth(
            ckyh::Url::parse(ORIGIN).unwrap(),
            request.public_key,
            300_000,
        )
        .unwrap();
    let auth = engine
        .membership()
        .finish_login(pending, response.into())
        .await
        .unwrap();
    let session = Session::new(&auth.authentication, valid_until);
    assert_eq!(
        DEVICES[0],
        SigningKey::from_bytes(&[13; 32]).verifying_key().to_bytes()
    );
    engine
        .membership()
        .authorize_device_key(&auth.authentication, DEVICES[0])
        .await
        .unwrap();
    engine
        .membership()
        .reserve_handle(&auth.authentication, "test_member", &[])
        .await
        .unwrap();
    let submission = cmbr::PinV2::seal(
        &cpns::FingerprintContext {
            community: "example",
            member: &passport.pseudonym(&scope()).to_hex(),
            field: "restricted-field",
        },
        b"true",
        &cpns::Salt::from_bytes(vec![11; 32]).unwrap(),
    );
    let fingerprint = *submission.fingerprint().as_bytes();
    engine
        .membership()
        .pin(&auth.authentication, "restricted-field", &submission)
        .await
        .unwrap();
    let f = Fixture {
        engine,
        passport,
        rng,
        db,
        auth,
        session,
        clock,
        credential_id,
        rules,
        fingerprint,
        config_until: valid_until,
        directory,
    };
    f.gate(expiry as i64).await;
    f
}

/// A community engine with the real first Root bootstrapped, and one holder
/// with no registered member: the entry point of the device-key (one
/// confirmation) JOIN, which never goes through a passkey.
pub async fn unrooted_engine_full<A: cgts::LegalVeto>(
    expiry: u64,
    wrap: impl FnOnce(Legal) -> A,
    rules: crbk::Rulebook,
) -> (
    EngineWith<storage::LibsqlStorage, A>,
    Passport,
    StdRng,
    Clock,
    tempfile::TempDir,
    crlt::Db,
    (Passport, StdRng),
) {
    let directory = tempfile::tempdir().unwrap();
    let db = open(
        &format!("file://{}", directory.path().join("community.db").display()),
        "",
    )
    .await;
    let clock = Clock(Arc::new(AtomicI64::new(NOW as i64)));
    let mut rng = StdRng::seed_from_u64(42);
    let passport = passport(&mut rng, expiry).await;
    let mut root_rng = StdRng::seed_from_u64(4242);
    let root_gate = GateId::new("global-test").unwrap();
    let root_issuer = IssuerKey::generate(
        &mut root_rng,
        KeyId::new("fixture-root-issuer").unwrap(),
        vec![root_gate.clone()],
    )
    .unwrap();
    let root_secret = HolderSecret::generate(&mut root_rng);
    let root_passport = blind_passport(
        &mut root_rng,
        &root_issuer,
        &root_secret,
        root_gate,
        expiry,
        7,
    )
    .await;
    let (policy, _) = policies(&db, rules).await;
    let mut configuration = config(expiry, expiry);
    configuration.passport.epoch = 7;
    let engine = Community::new(
        storage::LibsqlStorage::new(&db, scope(), 32).unwrap(),
        vec![passport.issuer().clone(), root_issuer.public_key().clone()],
        Parts {
            membership: members(&db, clock.clone()),
            gates: cgts::Gatekeeper::new(
                cgts::LibsqlStore::new(&db, "example").unwrap(),
                wrap(cgts::LegalGate::new(
                    cgts::legal_storage::LibsqlStore::new(&db, "example").unwrap(),
                    Authority,
                )),
            )
            .unwrap(),
            policy,
        },
        configuration,
    )
    .unwrap();
    (
        engine,
        passport,
        rng,
        clock,
        directory,
        db,
        (root_passport, root_rng),
    )
}

pub async fn unrooted_engine_with<A: cgts::LegalVeto>(
    expiry: u64,
    wrap: impl FnOnce(Legal) -> A,
) -> (
    EngineWith<storage::LibsqlStorage, A>,
    Passport,
    StdRng,
    Clock,
    tempfile::TempDir,
    crlt::Db,
    (Passport, StdRng),
) {
    unrooted_engine_full(expiry, wrap, rulebook()).await
}

pub async fn unrooted_engine(
    expiry: u64,
) -> (
    Engine<storage::LibsqlStorage>,
    Passport,
    StdRng,
    Clock,
    tempfile::TempDir,
    crlt::Db,
    (Passport, StdRng),
) {
    unrooted_engine_with(expiry, |legal| legal).await
}

pub async fn bare_engine(
    expiry: u64,
) -> (
    Engine<storage::LibsqlStorage>,
    Passport,
    StdRng,
    Clock,
    tempfile::TempDir,
) {
    let (engine, passport, rng, clock, directory, _db, (root, mut root_rng)) =
        unrooted_engine(expiry).await;
    bootstrap(&engine, &root, &mut root_rng, NOW).await;
    (engine, passport, rng, clock, directory)
}

impl<S: Storage> Fixture<S> {
    pub fn admission(&self) -> Admission<'_> {
        Admission {
            authentication: &self.auth.authentication,
            devices: &DEVICES,
            lease: crgs::YearMonth::new(2027, 9).unwrap(),
            session: &self.session,
            creation: None,
        }
    }
    pub async fn proof(&mut self) -> (Challenge, Presentation) {
        let now = self.clock.0.load(Ordering::SeqCst) as u64;
        let challenge = self.engine.begin(&mut self.rng, now).await.unwrap();
        let proof = present(&self.engine, &self.passport, &mut self.rng, &challenge, now).await;
        (challenge, proof)
    }
    pub async fn finish(
        &mut self,
        challenge: &Challenge,
        proof: &Presentation,
        now: u64,
    ) -> cmty::Result<Outcome> {
        self.clock.0.store(now as i64, Ordering::SeqCst);
        self.engine
            .finish(
                &mut self.rng,
                challenge,
                proof,
                Admission {
                    authentication: &self.auth.authentication,
                    devices: &DEVICES,
                    lease: crgs::YearMonth::new(2027, 9).unwrap(),
                    session: &self.session,
                    creation: None,
                },
                now,
            )
            .await
    }
    pub async fn issue(&mut self) -> Outcome {
        let (challenge, proof) = self.proof().await;
        let now = self.clock.0.load(Ordering::SeqCst) as u64;
        let outcome = self.finish(&challenge, &proof, now).await.unwrap();
        if matches!(&outcome, Outcome::Issued(_)) {
            assert_eq!(
                self.engine
                    .membership()
                    .member(&self.auth.authentication)
                    .await
                    .unwrap()
                    .unwrap()
                    .role,
                crgs::Role::Member
            );
        }
        outcome
    }
    pub async fn gate(&self, until: i64) {
        let snapshot = self.engine.snapshot(NOW).await.unwrap();
        let subject = self.passport.pseudonym(&scope()).to_hex();
        self.engine
            .gates()
            .run(
                cgts::Context {
                    snapshot: &snapshot.rules,
                    subject: &subject,
                    action: ADMISSION_ACTION,
                    now: NOW as i64,
                },
                &DevelopmentGate {
                    until,
                    transient: false,
                    fail: false,
                },
                &(),
            )
            .await
            .unwrap();
    }
    pub async fn withdraw(&self) {
        self.engine
            .gates()
            .withdraw(
                &self.passport.pseudonym(&scope()).to_hex(),
                "dev-test",
                "test-only",
            )
            .await
            .unwrap();
    }
    pub async fn ban(&self) {
        let order = clbs::Order {
            community: "example".into(),
            id: "legal-test".into(),
            subject: self.passport.pseudonym(&scope()).to_hex(),
            reference: "synthetic-authority".into(),
            entered_by: "authority".into(),
            kind: clbs::OrderKind::Legal {
                authority: "test-authority".into(),
            },
            scope: clbs::Scope::Member,
        };
        let proof = SigningKey::from_bytes(&[7; 32])
            .sign(&order.signing_payload().unwrap())
            .to_bytes()
            .to_vec();
        clbs::Gate::new(
            cgts::legal_storage::LibsqlStore::new(&self.db, "example").unwrap(),
            Authority,
        )
        .record_legal(&clbs::SignedOrder { order, proof })
        .await
        .unwrap();
    }
}

// The wallet trusts the selected origin's authenticated ring, then verifies the
// server-signed request. No unchecked PresentationRequest enters Passport::present.
pub async fn present<S: Storage, A: cgts::LegalVeto>(
    engine: &EngineWith<S, A>,
    passport: &Passport,
    rng: &mut StdRng,
    challenge: &Challenge,
    now: u64,
) -> Presentation {
    let ring = engine.snapshot(now).await.unwrap().signing_keys;
    let origin =
        AuthenticatedCommunity::from_authenticated_origin(engine.community().clone(), ring);
    passport
        .present(rng, &origin, challenge.signed_request(), now)
        .unwrap()
}

/// The default fixture with a Policy that signs snapshots valid for `snapshot_validity` seconds.
pub async fn fixture_validity(
    expiry: u64,
    valid_until: u64,
    snapshot_validity: u64,
) -> Fixture<storage::LibsqlStorage> {
    fixture_with_validity(
        expiry,
        valid_until,
        |db| storage::LibsqlStorage::new(db, scope(), 32).unwrap(),
        None,
        7,
        snapshot_validity,
    )
    .await
}

/// The issued credential of an admission outcome (a refusal or veto is a test failure).
pub fn issued_credential(outcome: Outcome) -> Box<IssuedCredential> {
    match outcome {
        Outcome::Issued(value) => value,
        _ => panic!("expected a credential"),
    }
}

/// Run one corrupting statement against the community's tables (a failing statement is a test
/// failure). Lives here, outside the measured source, with the other fixture failure arms.
pub async fn run_sql(db: &crlt::Community, sql: &str) {
    if let Err(error) = db.execute(sql, ()).await {
        panic!("{sql}: {error:?}");
    }
}
