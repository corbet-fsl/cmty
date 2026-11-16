//! The `CommitAuthority` contract that cmty hands to cblc, tested where it is defined: a
//! direct, ordered sequence of `check` calls on one prepared authority with the real owners.
//! (Not production source: `tests.rs` is outside the measured set.)
use crate::testkit as kit;

use super::*;
use kit::{EXPIRY, NOW, Open, fixture, grant, support};
use std::sync::Arc;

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

#[test]
fn an_owner_read_that_could_not_be_made_is_storage_and_every_refusal_stays_a_refusal() {
    // Transient: the owner could not be checked ("could not check"). cmbr reports a member
    // read that crossed a second inside the decision as Transition: timing, not a refusal.
    assert_eq!(policy_fault(cplc::Error::Storage), Error::Storage);
    for transient in [
        cmbr::Error::Unavailable,
        cmbr::Error::Busy,
        cmbr::Error::Transition,
    ] {
        assert_eq!(member_fault(transient), Error::Storage);
    }
    // Definite: the owner answered and refused, or its state is not what it must be.
    for refused in [
        cplc::Error::Conflict,
        cplc::Error::Missing,
        cplc::Error::Corrupt,
    ] {
        assert_eq!(policy_fault(refused), Error::Policy);
    }
    assert_eq!(member_fault(cmbr::Error::Restricted), Error::Membership);
    assert_eq!(member_fault(cmbr::Error::Identity), Error::Scope);
    // cblc sees a read that could not be made as storage (an unknown outcome),
    // and every other failure of the decision as a refusal.
    assert!(matches!(
        decision_error(Error::Storage),
        cgts::cblc::Error::Storage
    ));
    for refused in [Error::Policy, Error::Membership, Error::Scope, Error::Time] {
        assert!(matches!(
            decision_error(refused),
            cgts::cblc::Error::Admission
        ));
    }
}
