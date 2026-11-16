//! Branch rows of the publisher read and of the material publication that need one more
//! legitimate configuration or schedule.
use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

/// A clock reading `NOW` for the first `calls` samples and `then` afterwards.
fn stepped(calls: usize, then: u64) -> impl Fn() -> u64 + Send + Sync + 'static {
    let seen = AtomicUsize::new(0);
    move || {
        if seen.fetch_add(1, Ordering::SeqCst) < calls {
            NOW
        } else {
            then
        }
    }
}

async fn schedule(
    f: &Fixture<cmty::storage::LibsqlStorage>,
    rulebook: crbk::Rulebook,
    at: u64,
    epoch: u64,
) {
    f.engine
        .policy()
        .lock()
        .await
        .schedule_rules(
            Some(1),
            crbk::Change {
                rulebook,
                announced_at: NOW as i64,
                effective_at: at as i64,
                notice_seconds: 0,
                policy_epoch: epoch,
            },
        )
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_revision_taking_effect_during_a_historical_read_refuses_it() {
    let (f, value) = member().await;
    f.engine
        .enroll_account(
            Arc::new(f.auth.authentication.clone()),
            value,
            NOW,
            Arc::new(Session(f.clock.clone())),
        )
        .await
        .unwrap();
    let read = f.clock.clone();
    let slot = f
        .engine
        .publish_account_checkpoint(move || clbs::Clock::now(&read).unwrap() as u64)
        .await
        .unwrap()
        .slot;
    // The revision is legitimately scheduled; the read's own second reaches it.
    schedule(&f, rulebook(), NOW + 30, 2).await;
    let result = f
        .engine
        .account_checkpoint(Some(slot), stepped(5, NOW + 30))
        .await;
    assert!(matches!(result, Err(Error::Policy)));
    f.engine
        .account_shutdown()
        .unwrap()
        .shutdown()
        .await
        .unwrap();
}
