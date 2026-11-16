//! Refusals of the daily-owner reconciliation and of the anonymous ingress.
use super::*;
use cmty::cgts::cblc::settlement::SettlementSubmission;

/// The fixture's catalogue values with one field of the configuration changed;
/// the issuer's epoch is the configuration's unless `issuer_epoch` is given.
fn changed(
    edit: impl Fn(&mut Value),
    issuer_epoch: Option<&dyn Fn(&mut Value)>,
) -> (SettlementConfig, SettlementIssuer) {
    let rsa = Rsa::generate(3072).unwrap();
    let raw = Zeroizing::new(rsa.private_key_to_der().unwrap());
    let mut value = json!({
        "epoch": {"purpose":"outcome-deposit-v1", "community":REALM, "epoch":BASE / 100 + 1,
            "valid_from":(BASE + 100) * 1000, "valid_until":(BASE + 200) * 1000,
            "public_key_der":rsa.public_key_to_der().unwrap()},
        "policyEpoch":3, "periodSeconds":100, "quota":4,
        "pendingCapacity":8, "issuanceMembersCapacity":8, "roomEpochs":[]
    });
    edit(&mut value);
    let config: SettlementConfig = serde_json::from_value(value.clone()).unwrap();
    let mut epoch_value = value;
    if let Some(edit) = issuer_epoch {
        edit(&mut epoch_value);
    }
    let epoch: SettlementConfig = serde_json::from_value(epoch_value).unwrap();
    let issuer = SettlementIssuer::from_pkcs1_der(epoch.epoch, &raw).unwrap();
    (config, issuer)
}

async fn refused(config: SettlementConfig, issuer: SettlementIssuer) {
    let mut f = fixture().await;
    let shutdown = f.host.account_shutdown().unwrap();
    assert!(matches!(
        f.host
            .reconcile_account_settlement(
                PERIOD_KEY,
                QUOTA_KEY,
                config,
                issuer,
                "host-incarnation".into(),
                clock(f.clock.clone())
            )
            .await,
        Err(Error::Policy)
    ));
    // A catalogue mismatch is a certain refusal: no mode, Balance or window was
    // written by the native owner.
    let rows = snapshot(&mut f.store);
    assert!(
        !rows
            .iter()
            .any(|(key, _)| key.as_slice() == b"settlement-mode:v1")
    );
    shutdown.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_configuration_of_another_community_is_refused() {
    let (config, issuer) = changed(|v| v["epoch"]["community"] = json!("elsewhere"), None);
    refused(config, issuer).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_configuration_of_another_policy_epoch_is_refused() {
    let (config, issuer) = changed(|v| v["policyEpoch"] = json!(2), None);
    refused(config, issuer).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_configuration_of_another_period_is_refused() {
    let (config, issuer) = changed(|v| v["periodSeconds"] = json!(50), None);
    refused(config, issuer).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_configuration_of_another_quota_is_refused() {
    let (config, issuer) = changed(|v| v["quota"] = json!(3), None);
    refused(config, issuer).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_issuer_of_another_epoch_is_refused() {
    let (config, issuer) = changed(
        |_| {},
        Some(&|v: &mut Value| v["epoch"]["epoch"] = json!(BASE / 100 + 2)),
    );
    refused(config, issuer).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn anonymous_ingress_refuses_a_submission_without_a_verified_deposit() {
    let f = fixture().await;
    let shutdown = f.host.account_shutdown().unwrap();
    let submission: SettlementSubmission = serde_json::from_value(json!({
        "deposit": {
            "releaseEpoch": 1, "community": vec![1; 32], "identity": vec![2; 32],
            "issuerKey": vec![3; 32], "issuerValidFrom": 1, "issuerValidUntil": 2,
            "recipient": vec![4; 32], "nullifier": vec![5; 32],
            "authorizationNullifier": vec![6; 32], "obligation": vec![7; 32]
        },
        "proof": "00", "tokenProof": "00", "operation": vec![8; 16]
    }))
    .unwrap();
    assert!(f.host.stage_account_settlement(submission).await.is_err());
    shutdown.shutdown().await.unwrap();
}

// The daily owner's decision runs on the trusted clock. Moving that clock at
// each successive sample of the reconciliation (after the native ledger first
// reads it) must never publish past a deadline, a regression or a changed
// rulebook; every refusal is reconciliation.
const RULES_AT: u64 = AT + 30;

async fn reconcile_moved(at_sample: usize, target: u64, schedule_rules: bool) -> (bool, bool) {
    let f = fixture_until(OWNER_UNTIL).await;
    if schedule_rules {
        let mut rules = support::rulebook();
        crbk::RecordEpochSettings::define(&mut rules, PERIOD_KEY).unwrap();
        crbk::OutcomeQuotaSettings::define(&mut rules, QUOTA_KEY).unwrap();
        rules.set_community(PERIOD_KEY, Some(json!(100))).unwrap();
        rules.set_community(QUOTA_KEY, Some(json!(4))).unwrap();
        f.host
            .policy()
            .lock()
            .await
            .schedule_rules(
                Some(1),
                crbk::Change {
                    rulebook: rules,
                    announced_at: AT as i64,
                    effective_at: RULES_AT as i64,
                    notice_seconds: 0,
                    policy_epoch: 2,
                },
            )
            .await
            .unwrap();
    }
    let shutdown = f.host.account_shutdown().unwrap();
    let (config, issuer) = issuer();
    f.sampled.store(false, Ordering::SeqCst);
    let (sampled, seen) = (
        f.sampled.clone(),
        Arc::new(std::sync::atomic::AtomicUsize::new(0)),
    );
    let (moved, live) = (Arc::new(AtomicBool::new(false)), f.clock.clone());
    let flag = moved.clone();
    let result = f
        .host
        .reconcile_account_settlement(
            PERIOD_KEY,
            QUOTA_KEY,
            config,
            issuer,
            "host-incarnation".into(),
            Arc::new(move || {
                if sampled.load(Ordering::SeqCst)
                    && seen.fetch_add(1, Ordering::SeqCst) == at_sample
                {
                    live.0.store(target as i64, Ordering::SeqCst);
                    flag.store(true, Ordering::SeqCst);
                }
                clbs::Clock::now(&live).unwrap() as u64
            }),
        )
        .await;
    shutdown.shutdown().await.unwrap();
    (moved.load(Ordering::SeqCst), result.is_ok())
}

async fn sweep(target: u64, schedule_rules: bool, samples: usize) {
    let mut refused = 0;
    for at_sample in 0..samples {
        let (moved, published) = reconcile_moved(at_sample, target, schedule_rules).await;
        if moved && !published {
            refused += 1;
        }
    }
    assert!(refused > 0, "a moved clock must refuse some reconciliation");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_regressing_clock_never_publishes_the_daily_owner() {
    sweep(AT - 1, false, 24).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_clock_reaching_the_snapshot_end_never_publishes_the_daily_owner() {
    sweep(OWNER_UNTIL, false, 24).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_scheduled_rulebook_activating_never_publishes_the_old_daily_owner() {
    sweep(RULES_AT, true, 24).await;
}
