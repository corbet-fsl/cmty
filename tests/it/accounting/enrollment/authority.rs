//! The final member authority at the native commit decision: every refusal of the original
//! session, Policy, Membership and enrollment-trust owners, driven through the real native
//! ledger with scripted live owners.
use super::*;
use crate::accounting::authority::Scripted;
use cmty::cgts::cblc::contracts::RecipientRequest;
use std::{future::Future, sync::atomic::Ordering};
use tokio::runtime::Handle;

/// Run an owner mutation to completion from the native worker thread.
fn run<F: Future<Output = ()> + Send + 'static>(handle: &Handle, future: F) {
    let (done, wait) = std::sync::mpsc::channel();
    handle.spawn(async move {
        future.await;
        done.send(()).unwrap();
    });
    wait.recv().unwrap();
}

fn order(subject: String) -> clbs::SignedOrder {
    let order = clbs::Order {
        community: "example".into(),
        id: "authority-test".into(),
        subject,
        reference: "native commit authority".into(),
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
    clbs::SignedOrder { order, proof }
}

/// The enrollment commit runs against a scripted session. The session function receives the
/// fixture and the runtime handle, so its second check can change the real owners from inside
/// the commit decision.
async fn enroll(
    session: impl FnOnce(&Fixture<cmty::storage::LibsqlStorage>, Handle) -> Arc<Scripted>,
) -> cmty::Result<()> {
    let mut f = fixture(EXPIRY, EXPIRY).await;
    let trust = publish_original_balance(&f).await;
    let Outcome::Issued(issued) = issue_account(&mut f, DEVICES[0]).await.unwrap() else {
        panic!("actual passport admission and Policy grant")
    };
    let value = delegation(issued.account.unwrap());
    let (service, publisher) =
        services_with(trust, real(f.clock.clone()), real(f.clock.clone())).await;
    f.engine = f
        .engine
        .with_native_account_enrollment(service, publisher)
        .await
        .unwrap();
    let session = session(&f, Handle::current());
    let auth = Arc::new(f.auth.authentication.clone());
    let result = f
        .engine
        .enroll_account(auth, value, NOW, session)
        .await
        .map(|_| ());
    f.engine
        .account_shutdown()
        .unwrap()
        .shutdown()
        .await
        .unwrap();
    result
}

fn real(read: Clock) -> LiveClock {
    Box::new(move || clbs::Clock::now(&read).unwrap() as u64)
}

fn session(
    hook: impl Fn(usize, u64) -> cmty::Result<()> + Send + Sync + 'static,
    until: impl Fn(usize) -> u64 + Send + Sync + 'static,
) -> Arc<Scripted> {
    Scripted::new(Box::new(hook), Box::new(until))
}

fn failing(
    call: usize,
) -> impl FnOnce(&Fixture<cmty::storage::LibsqlStorage>, Handle) -> Arc<Scripted> {
    move |_, _| {
        session(
            move |n, _| if n == call { Err(Error::Time) } else { Ok(()) },
            |_| EXPIRY,
        )
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_live_session_commits_and_every_session_refusal_inside_the_decision_fails_closed() {
    let live =
        |f: &Fixture<cmty::storage::LibsqlStorage>, _: Handle| Scripted::live(f.clock.clone());
    assert!(enroll(live).await.is_ok());
    // Call 1 is the preparation check; 2 and 3 are the first and last reads of the decision.
    for call in [2, 3] {
        let result = enroll(failing(call)).await;
        assert!(matches!(result, Err(Error::Gate)), "call {call}");
    }
    // The session's exclusive expiry reaches the decision second.
    let ended =
        |_: &Fixture<_>, _: Handle| session(|_, _| Ok(()), |n| if n == 2 { NOW } else { EXPIRY });
    assert!(matches!(enroll(ended).await, Err(Error::Gate)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_that_could_not_be_checked_inside_the_decision_is_reconciled() {
    // The host could not check the session (its own storage failed): that is no refusal.
    // Nothing committed, and the outcome stays to be reconciled, never refused.
    let unchecked = |_: &Fixture<cmty::storage::LibsqlStorage>, _: Handle| {
        session(
            |n, _| if n == 2 { Err(Error::Storage) } else { Ok(()) },
            |_| EXPIRY,
        )
    };
    assert!(matches!(enroll(unchecked).await, Err(Error::Reconcile)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_crossed_inside_the_decision_before_the_member_read_is_reconciled() {
    // The trusted clock moves on by one second inside the decision, before the member read:
    // cmbr refuses to read across a second (Transition). That is timing, not a refusal:
    // nothing committed, and the outcome stays to be reconciled.
    let crossing = |f: &Fixture<cmty::storage::LibsqlStorage>, _: Handle| {
        let clock = f.clock.clone();
        session(
            move |n, _| {
                if n == 2 {
                    clock.0.fetch_add(1, Ordering::SeqCst);
                }
                Ok(())
            },
            |_| EXPIRY,
        )
    };
    assert!(matches!(enroll(crossing).await, Err(Error::Reconcile)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_member_who_loses_standing_inside_the_decision_never_commits() {
    // A legal order recorded after preparation, before the owner reads.
    let ban = |f: &Fixture<cmty::storage::LibsqlStorage>, handle: Handle| {
        let db = f.db.clone();
        let subject = f.passport.pseudonym(&scope()).to_hex();
        session(
            move |n, _| {
                if n == 2 {
                    let (db, subject) = (db.clone(), subject.clone());
                    run(&handle, async move {
                        clbs::Gate::new(
                            cgts::legal_storage::LibsqlStore::new(&db, "example").unwrap(),
                            Authority,
                        )
                        .record_legal(&order(subject))
                        .await
                        .unwrap();
                    });
                }
                Ok(())
            },
            |_| EXPIRY,
        )
    };
    assert!(matches!(enroll(ban).await, Err(Error::Gate)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_member_update_asks_the_registry_lineage_of_the_entered_authority() {
    let (f, value) = member().await;
    let auth = Arc::new(f.auth.authentication.clone());
    let session: Arc<dyn AccountSession> = Scripted::live(f.clock.clone());
    let grant = value.admission.clone();
    let request = |device: &str| AccountServiceRequest::RegisterRecordRecipient {
        grant: grant.clone(),
        authorization: value.authorization.clone(),
        request: RecipientRequest {
            community: Sha256::digest(b"example").into(),
            owner: B64
                .decode(grant.member_id.as_bytes())
                .unwrap()
                .try_into()
                .unwrap(),
            recipient_key: [41; 32],
            chat_public_key: device.into(),
            lineage_epoch: 0,
            issued_at: NOW,
            expires_at: NOW + 60,
            signature: String::new(),
        },
    };
    // The unsigned recipient is refused by the native owner, but only after the witness for the
    // authorized device was asked of the entered authority. The refusal comes before the
    // ledger's transaction, so it is certain (ACCOUNT-ERROR-RULING): Gate, not Reconcile.
    let result = f
        .engine
        .account(
            auth.clone(),
            request(&grant.chat_public_key),
            NOW,
            session.clone(),
        )
        .await;
    assert!(matches!(result, Err(Error::Gate)));
    f.engine
        .account_shutdown()
        .unwrap()
        .shutdown()
        .await
        .unwrap();
}

/// An enrolled member whose native ledger reads its own controllable second.
async fn status_world(
    ledger_now: Arc<std::sync::atomic::AtomicI64>,
) -> (
    Fixture<cmty::storage::LibsqlStorage>,
    AccountingDelegation,
    AccountServiceRequest,
) {
    status_world_on(Box::new(move || ledger_now.load(Ordering::SeqCst) as u64)).await
}

async fn status_world_on(
    ledger: LiveClock,
) -> (
    Fixture<cmty::storage::LibsqlStorage>,
    AccountingDelegation,
    AccountServiceRequest,
) {
    let mut f = fixture(EXPIRY, EXPIRY).await;
    let trust = publish_original_balance(&f).await;
    let Outcome::Issued(issued) = issue_account(&mut f, DEVICES[0]).await.unwrap() else {
        panic!("actual passport admission and Policy grant")
    };
    let value = delegation(issued.account.unwrap());
    let read = f.clock.clone();
    let (service, publisher) = services_with(trust, real(read), ledger).await;
    f.engine = f
        .engine
        .with_native_account_enrollment(service, publisher)
        .await
        .unwrap();
    let wire = signed_status(value.admission.clone(), &SigningKey::from_bytes(&[13; 32]));
    let session: Arc<dyn AccountSession> = Scripted::live(f.clock.clone());
    f.engine
        .enroll_account(
            Arc::new(f.auth.authentication.clone()),
            value.clone(),
            NOW,
            session,
        )
        .await
        .unwrap();
    (f, value, wire)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_enrolled_member_reads_status_through_the_same_final_authority() {
    let ledger_now = Arc::new(std::sync::atomic::AtomicI64::new(NOW as i64));
    let (f, _value, wire) = status_world(ledger_now).await;
    let session: Arc<dyn AccountSession> = Scripted::live(f.clock.clone());
    let auth = Arc::new(f.auth.authentication.clone());
    assert!(f.engine.account(auth, wire, NOW, session).await.is_ok());
    f.engine
        .account_shutdown()
        .unwrap()
        .shutdown()
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_native_clock_behind_the_preparation_second_cannot_commit() {
    let ledger_now = Arc::new(std::sync::atomic::AtomicI64::new(NOW as i64));
    let (f, _value, wire) = status_world(ledger_now.clone()).await;
    // The host's second moves on while the native owner's clock still lags it.
    f.clock.0.store((NOW + 5) as i64, Ordering::SeqCst);
    ledger_now.store((NOW + 3) as i64, Ordering::SeqCst);
    let session = Scripted::new(Box::new(|_, _| Ok(())), Box::new(|_| EXPIRY));
    let auth = Arc::new(f.auth.authentication.clone());
    let result = f.engine.account(auth, wire, NOW + 5, session).await;
    assert!(result.is_err());
    f.engine
        .account_shutdown()
        .unwrap()
        .shutdown()
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_grant_that_outlives_a_scheduled_policy_revision_is_not_prepared() {
    let ledger_now = Arc::new(std::sync::atomic::AtomicI64::new(NOW as i64));
    let (f, _value, wire) = status_world(ledger_now.clone()).await;
    f.engine
        .policy()
        .lock()
        .await
        .schedule_rules(
            Some(1),
            crbk::Change {
                rulebook: rulebook(),
                announced_at: NOW as i64,
                effective_at: (NOW + 30) as i64,
                notice_seconds: 0,
                policy_epoch: 2,
            },
        )
        .await
        .unwrap();
    let session = Scripted::new(Box::new(|_, _| Ok(())), Box::new(|_| EXPIRY));
    let auth = Arc::new(f.auth.authentication.clone());
    let result = f.engine.account(auth, wire, NOW, session).await;
    // The verified settings end at the revision, before the grant does.
    assert!(matches!(result, Err(Error::Membership)));
    f.engine
        .account_shutdown()
        .unwrap()
        .shutdown()
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_device_withdrawn_from_the_registry_inside_the_decision_never_commits() {
    // The device rows are removed by an independent writer (not the member queue, which the
    // decision holds) after preparation and before the owner reads.
    let withdraw = |f: &Fixture<cmty::storage::LibsqlStorage>, handle: Handle| {
        let db = f.db.community("example").unwrap();
        session(
            move |n, _| {
                if n == 2 {
                    let db = db.clone();
                    run(&handle, async move {
                        db.execute("DELETE FROM cmbr_device_keys", ())
                            .await
                            .unwrap();
                        db.execute("DELETE FROM cvld_device_registry", ())
                            .await
                            .unwrap();
                    });
                }
                Ok(())
            },
            |_| EXPIRY,
        )
    };
    assert!(matches!(enroll(withdraw).await, Err(Error::Gate)));
}
