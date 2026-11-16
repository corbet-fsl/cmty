//! The publisher's `CommitAuthority` contract, driven directly on one captured authority with
//! the real owners. (Not production source: `tests.rs` is outside the measured set.)
#[path = "../testkit/tests.rs"]
#[allow(clippy::duplicate_mod)]
mod kit;

use super::*;
use kit::{EXPIRY, NOW, fixture, publish_balance, support};
use std::sync::Arc;

async fn blocking<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(work).await.unwrap()
}

type Engine = support::Engine<crate::storage::LibsqlStorage>;

/// A fresh captured authority on the engine's Policy; dropping it releases the Policy.
async fn captured(engine: &Engine) -> Arc<dyn CommitAuthority> {
    engine.capture_checkpoint(|| NOW).await.unwrap().0
}

async fn world() -> support::Fixture<crate::storage::LibsqlStorage> {
    let f = fixture(EXPIRY, EXPIRY).await;
    publish_balance(&f).await;
    f
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_publisher_check_spends_the_authority_and_the_boundary_walk() {
    let world = world().await;
    let engine = &world.engine;
    // A good second commits and a crossed second without a boundary changes nothing.
    let live = captured(engine).await;
    let probe = live.clone();
    assert!(blocking(move || probe.check(NOW)).await.is_ok());
    let probe = live.clone();
    assert!(
        !blocking(move || probe.boundary_crossed(NOW, NOW + 1))
            .await
            .unwrap()
    );
    drop(live);
    // A check older than the captured second is refused, and then nothing is reusable.
    let spent = captured(engine).await;
    let probe = spent.clone();
    assert!(blocking(move || probe.check(NOW - 1)).await.is_err());
    let probe = spent.clone();
    assert!(blocking(move || probe.check(NOW)).await.is_err());
    let probe = spent.clone();
    assert!(
        blocking(move || probe.boundary_crossed(NOW, NOW))
            .await
            .is_err()
    );
    drop(spent);
    // The boundary walk refuses a second that is not the one last checked ...
    let walk = captured(engine).await;
    let probe = walk.clone();
    assert!(
        blocking(move || probe.boundary_crossed(NOW - 1, NOW))
            .await
            .is_err()
    );
    drop(walk);
    // ... and one that runs backwards.
    let walk = captured(engine).await;
    let probe = walk.clone();
    assert!(
        blocking(move || probe.boundary_crossed(NOW, NOW - 1))
            .await
            .is_err()
    );
    drop(walk);
    // The snapshot and passport deadline is a boundary.
    let walk = captured(engine).await;
    let probe = walk.clone();
    assert!(
        blocking(move || probe.boundary_crossed(NOW, EXPIRY))
            .await
            .unwrap()
    );
}

async fn corrupted(sql: String) -> std::result::Result<(), cgts::cblc::Error> {
    let world = world().await;
    let db = world.db.community("example").unwrap();
    let authority = captured(&world.engine).await;
    if let Err(error) = db.execute(&sql, ()).await {
        panic!("{sql}: {error:?}");
    }
    blocking(move || authority.check(NOW)).await
}

#[tokio::test(flavor = "multi_thread")]
async fn corrupted_stored_rulebook_rows_refuse_the_publisher_check() {
    // The same revision with another epoch (corruption of an append-only header).
    assert!(matches!(
        corrupted("UPDATE rulebook_revision SET policy_epoch = 1000".into()).await,
        Err(cgts::cblc::Error::Admission)
    ));
    // The same revision with another community value (corruption of immutable content).
    assert!(matches!(
        corrupted(format!(
            "INSERT INTO community_value (revision, entry_key, payload) VALUES (1, '{}', 'false')",
            crbk::gate_key(crbk::GateLevel::Community, "dev-test")
        ))
        .await,
        Err(cgts::cblc::Error::Admission)
    ));
}
