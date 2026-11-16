//! Shared harness of the library-level owner tests: the integration fixtures, a published
//! Balance and an issued account grant. (Not production source: `tests.rs` is outside the
//! measured set.)
#![allow(dead_code, unused_imports)]
#[path = "../../../../tests/it/support/mod.rs"]
#[allow(clippy::duplicate_mod)]
pub mod support;

use crate::{AccountAdmission, AccountSession, Admission, Error, Outcome, Result};
use cgts::cblc::{
    accounting::AccountPolicy,
    accounting_ledger::AccountLedgerPolicy,
    admission::{AdmissionGrant, AdmissionTrust},
};
use data_encoding::BASE64URL_NOPAD as B64;
use sha2::{Digest, Sha256};
pub use support::{DEVICES, EXPIRY, NOW, fixture};

/// A session that accepts every second and ends far after the grant.
pub struct Open;
impl AccountSession for Open {
    fn valid_until(&self) -> u64 {
        u64::MAX / 4
    }
    fn check(&self, _: u64) -> Result<()> {
        Ok(())
    }
}

pub fn ledger_policy() -> AccountLedgerPolicy {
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

pub async fn publish_balance(
    f: &support::Fixture<crate::storage::LibsqlStorage>,
) -> AdmissionTrust {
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

pub async fn grant(f: &mut support::Fixture<crate::storage::LibsqlStorage>) -> AdmissionGrant {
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
