//! Host-owned account publication and installation boundaries of the combined owner.
use super::settlement::{PERIOD_KEY, QUOTA_KEY, clock, fixture, issuer};
use super::*;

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
