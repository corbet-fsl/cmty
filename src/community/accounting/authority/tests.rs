//! The `CommitAuthority` contract that cmty hands to cblc, tested where it is defined: a
//! direct, ordered sequence of `check` calls on one prepared authority with the real owners.
//! (Not production source: `tests.rs` is outside the measured set.)
#[path = "../../../../tests/it/support/mod.rs"]
#[allow(clippy::duplicate_mod)]
mod support;

use super::*;
use cgts::cblc::{
    accounting::AccountPolicy,
    accounting_ledger::AccountLedgerPolicy,
    admission::{AdmissionGrant, AdmissionTrust},
};
use data_encoding::BASE64URL_NOPAD as B64;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use support::{DEVICES, EXPIRY, NOW, fixture};

/// A session that accepts every second and ends far after the grant.
struct Open;
impl AccountSession for Open {
    fn valid_until(&self) -> u64 {
        u64::MAX / 4
    }
    fn check(&self, _: u64) -> Result<()> {
        Ok(())
    }
}

fn ledger_policy() -> AccountLedgerPolicy {
    AccountLedgerPolicy {
        account: AccountPolicy {
            initial_credit: 3,
            maximum_available: 4,
            outgoing_reservation: 1,
            incoming_reservation: 1,
            policy_revision: 1,
            policy_valid_from: NOW - 1,
            policy_valid_until: EXPIRY,
            newcomer_period: 100,
            rate_window: 1000,
            newcomer_admissions: 2,
            maximum_admissions: 4,
            refill_period: 100,
            refill_units: 1,
            abandon_after: 1000,
        },
        max_authorization_seconds: 100,
        max_proof_bytes: 4 * 1024 * 1024,
        checkpoint_period_seconds: 1000,
    }
}

async fn publish_balance(f: &support::Fixture<crate::storage::LibsqlStorage>) -> AdmissionTrust {
    let mut policy = f.engine.policy().lock().await;
    let fixture: serde_json::Value = serde_json::from_slice(include_bytes!(
        "../../../../tests/it/fixtures/balance-material-v2.json"
    ))
    .unwrap();
    let mut material: cplc::PublicVerifierMaterial =
        serde_json::from_value(fixture["material"].clone()).unwrap();
    material.community = "example".into();
    material.policy = ledger_policy();
    material.policy_digest = material
        .policy
        .account
        .digest(&Sha256::digest(b"example").into())
        .unwrap();
    let version = policy.balance_version(NOW).await.unwrap();
    material.revision = version.revision;
    material.policy_epoch = version.epoch;
    let trust = AdmissionTrust {
        community_id: "example".into(),
        policy_digest: B64.encode(&[3; 32]),
        policy_keys: policy.key_ring().unwrap().clone(),
    };
    policy.publish_balance(material, NOW).await.unwrap();
    trust
}

async fn grant(f: &mut support::Fixture<crate::storage::LibsqlStorage>) -> AdmissionGrant {
    publish_balance(f).await;
    let (challenge, proof) = f.proof().await;
    let outcome = f
        .engine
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
                device: DEVICES[0],
            },
            NOW,
            async |_, _| Ok(Vec::new()),
        )
        .await
        .unwrap();
    let Outcome::Issued(issued) = outcome else {
        panic!("actual passport admission and Policy grant")
    };
    issued.account.unwrap()
}

async fn prepared(
    f: &support::Fixture<crate::storage::LibsqlStorage>,
    grant: &AdmissionGrant,
) -> Prepared {
    f.engine
        .prepare_account_member(
            Arc::new(f.auth.authentication.clone()),
            grant,
            NOW,
            Arc::new(Open),
            false,
        )
        .await
        .unwrap()
}

/// `check` blocks on the runtime, so it runs where cblc runs it: a blocking thread.
async fn check(
    authority: &Arc<dyn CommitAuthority>,
    observed: u64,
) -> std::result::Result<(), cgts::cblc::Error> {
    let authority = authority.clone();
    tokio::task::spawn_blocking(move || authority.check(observed))
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_check_leaves_no_reusable_observation() {
    let mut f = fixture(EXPIRY, EXPIRY).await;
    let grant = grant(&mut f).await;
    let authority = prepared(&f, &grant).await.authority;
    // The prepared second passes.
    assert!(check(&authority, NOW).await.is_ok());
    // The grant's own exclusive expiry refuses, whatever the session and settings still say.
    assert!(check(&authority, grant.expires_at).await.is_err());
    // After a refusal the authority is spent: even the earlier second is refused now.
    assert!(check(&authority, NOW).await.is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rulebook_revision_appended_after_preparation_refuses_the_check() {
    let mut f = fixture(EXPIRY, EXPIRY).await;
    let grant = grant(&mut f).await;
    let authority = prepared(&f, &grant).await.authority;
    // An independent rulebook writer appends a revision that takes effect before the grant ends.
    let store = crbk::LibsqlStore::new(f.db.clone());
    let latest = crbk::Storage::load(&store, "example", crbk::Selection::Latest)
        .await
        .unwrap()
        .unwrap();
    crbk::Storage::append(
        &store,
        "example",
        Some(latest.revision),
        crbk::Change {
            rulebook: latest.change.rulebook.clone(),
            announced_at: NOW as i64,
            effective_at: (NOW + 30) as i64,
            notice_seconds: 0,
            policy_epoch: 2,
        },
    )
    .await
    .unwrap();
    assert!(check(&authority, NOW + 30).await.is_err());
}

/// A session whose second check, inside the commit decision, runs an independent raw write.
struct Tamper {
    calls: std::sync::atomic::AtomicUsize,
    handle: tokio::runtime::Handle,
    sql: String,
    db: crlt::Community,
}
impl AccountSession for Tamper {
    fn valid_until(&self) -> u64 {
        u64::MAX / 4
    }
    fn check(&self, _: u64) -> Result<()> {
        if self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 1 {
            let (done, wait) = std::sync::mpsc::channel();
            let (db, sql) = (self.db.clone(), self.sql.clone());
            self.handle.spawn(async move {
                db.execute(&sql, ()).await.unwrap();
                done.send(()).unwrap();
            });
            wait.recv().unwrap();
        }
        Ok(())
    }
}

async fn tampered_check(sql: String) -> std::result::Result<(), cgts::cblc::Error> {
    let mut f = fixture(EXPIRY, EXPIRY).await;
    let grant = grant(&mut f).await;
    let session = Arc::new(Tamper {
        calls: std::sync::atomic::AtomicUsize::new(0),
        handle: tokio::runtime::Handle::current(),
        sql,
        db: f.db.community("example").unwrap(),
    });
    let authority = f
        .engine
        .prepare_account_member(
            Arc::new(f.auth.authentication.clone()),
            &grant,
            NOW,
            session,
            false,
        )
        .await
        .unwrap()
        .authority;
    check(&authority, NOW).await
}

#[tokio::test(flavor = "multi_thread")]
async fn corrupted_stored_rulebook_rows_refuse_the_check() {
    // The same revision with another policy epoch (corruption of an append-only header).
    assert!(matches!(
        tampered_check("UPDATE rulebook_revision SET policy_epoch = 1000".into()).await,
        Err(cgts::cblc::Error::Admission)
    ));
    // The same revision with another community value (corruption of immutable content).
    assert!(matches!(
        tampered_check(format!(
            "INSERT INTO community_value (revision, entry_key, payload) VALUES (1, '{}', 'false')",
            crbk::gate_key(crbk::GateLevel::Community, "dev-test")
        ))
        .await,
        Err(cgts::cblc::Error::Admission)
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_device_removed_from_the_registry_refuses_the_check_with_an_admission_error() {
    assert!(matches!(
        tampered_check("DELETE FROM cmbr_device_keys".into()).await,
        Err(cgts::cblc::Error::Admission)
    ));
}
