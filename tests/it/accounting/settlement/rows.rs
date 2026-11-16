//! Publication of the native material before any daily settlement is configured.
use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn material_of_an_owner_without_daily_settlement_publishes_its_policy_window_only() {
    let f = fixture().await;
    let shutdown = f.host.account_shutdown().unwrap();
    let feed = f
        .host
        .publish_account_material(PERIOD_KEY, || AT)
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
    assert!(material.settlement.is_none());
    assert!(material.record_epoch.is_none());
    drop(policy);
    shutdown.shutdown().await.unwrap();
}
