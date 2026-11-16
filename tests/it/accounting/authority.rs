//! Preparation of the member authority: every refusal of the original session, membership,
//! Policy and grant owners before a command may enter the native ledger.
use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

pub(crate) type Script = Box<dyn Fn(usize, u64) -> cmty::Result<()> + Send + Sync>;
pub(crate) type Until = Box<dyn Fn(usize) -> u64 + Send + Sync>;

/// A host session whose answers are scripted by call number (1-based).
pub(crate) struct Scripted {
    checks: AtomicUsize,
    untils: AtomicUsize,
    check: Script,
    until: Until,
}

impl Scripted {
    pub(crate) fn new(check: Script, until: Until) -> Arc<Self> {
        Arc::new(Self {
            checks: AtomicUsize::new(0),
            untils: AtomicUsize::new(0),
            check,
            until,
        })
    }
    pub(crate) fn live(clock: Clock) -> Arc<Self> {
        Self::new(
            Box::new(move |_, observed| {
                if clbs::Clock::now(&clock)
                    .ok()
                    .and_then(|now| u64::try_from(now).ok())
                    == Some(observed)
                {
                    Ok(())
                } else {
                    Err(Error::Time)
                }
            }),
            Box::new(|_| EXPIRY),
        )
    }
}

impl AccountSession for Scripted {
    fn valid_until(&self) -> u64 {
        (self.until)(self.untils.fetch_add(1, Ordering::SeqCst) + 1)
    }
    fn check(&self, observed: u64) -> cmty::Result<()> {
        (self.check)(self.checks.fetch_add(1, Ordering::SeqCst) + 1, observed)
    }
}

async fn issue_grant(f: &mut Fixture<cmty::storage::LibsqlStorage>) -> AdmissionGrant {
    publish_original_balance(f).await;
    let Outcome::Issued(issued) = issue_account(f, DEVICES[0]).await.unwrap() else {
        panic!("actual passport admission and Policy grant")
    };
    issued.account.unwrap()
}

async fn status(
    f: &Fixture<cmty::storage::LibsqlStorage>,
    grant: AdmissionGrant,
    now: u64,
    session: Arc<dyn AccountSession>,
) -> cmty::Result<AccountServiceResponse> {
    tampered(f, grant, now, session, |_| ()).await
}

/// A status request signed over the genuine grant, whose grant field is changed afterwards: the
/// host checks refuse it before any signature is read.
async fn tampered(
    f: &Fixture<cmty::storage::LibsqlStorage>,
    grant: AdmissionGrant,
    now: u64,
    session: Arc<dyn AccountSession>,
    change: impl FnOnce(&mut AdmissionGrant),
) -> cmty::Result<AccountServiceResponse> {
    let mut wire = signed_status(grant, &SigningKey::from_bytes(&[13; 32]));
    let AccountServiceRequest::Status { grant, .. } = &mut wire else {
        unreachable!()
    };
    change(grant);
    f.engine
        .account(Arc::new(f.auth.authentication.clone()), wire, now, session)
        .await
}

fn never(_: usize, _: u64) -> cmty::Result<()> {
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn the_host_session_must_hold_before_any_member_owner_is_read() {
    let mut f = fixture(EXPIRY, EXPIRY).await;
    let grant = issue_grant(&mut f).await;
    // The control: the live session passes every preparation check and only the missing
    // native service refuses.
    assert!(matches!(
        status(&f, grant.clone(), NOW, Scripted::live(f.clock.clone())).await,
        Err(Error::AccountUnavailable)
    ));
    let refused = Scripted::new(Box::new(|_, _| Err(Error::Time)), Box::new(|_| EXPIRY));
    assert!(matches!(
        status(&f, grant.clone(), NOW, refused).await,
        Err(Error::Time)
    ));
    // The session's exclusive expiry is the preparation second itself.
    let ended = Scripted::new(Box::new(never), Box::new(|_| NOW));
    assert!(matches!(
        status(&f, grant, NOW, ended).await,
        Err(Error::Time)
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_grant_must_match_every_current_owner_before_the_native_service_is_asked() {
    let mut f = fixture(EXPIRY, EXPIRY).await;
    let grant = issue_grant(&mut f).await;
    let natural = grant.expires_at;
    for change in 0..5 {
        let live = Scripted::live(f.clock.clone());
        let result = tampered(&f, grant.clone(), NOW, live, |g| match change {
            // Not base64, and the wrong length.
            0 => g.chat_public_key = "***".into(),
            1 => g.chat_public_key = B64.encode(&[1u8; 31]),
            // Issued after the host's second.
            2 => g.issued_at = NOW + 1,
            // Outlives the member's lease.
            3 => g.expires_at = 4_000_000_000,
            // Outlives the verified settings.
            4 => g.expires_at = natural + 1,
            _ => unreachable!(),
        })
        .await;
        assert!(
            matches!(result, Err(Error::Membership)),
            "change {change}: {:?}",
            result.err()
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_grant_cannot_outlive_the_hosts_configured_lifetime() {
    // The host configuration is the shortest authority while the grant is still inside the
    // verified settings.
    let mut f = fixture(EXPIRY, NOW + 50_000).await;
    let grant = issue_grant(&mut f).await;
    let live = Scripted::live(f.clock.clone());
    let result = tampered(&f, grant, NOW, live, |g| g.expires_at = NOW + 50_001).await;
    assert!(matches!(result, Err(Error::Membership)));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_member_past_the_end_of_the_lease_cannot_prepare_a_command() {
    let long = NOW + 400 * 86_400;
    let mut f = fixture(long, long).await;
    let grant = issue_grant(&mut f).await;
    for at in [NOW + 200 * 86_400, NOW + 300 * 86_400] {
        let session = Scripted::new(Box::new(never), Box::new(|_| u64::MAX / 4));
        let result = tampered(&f, grant.clone(), at, session, |g| g.expires_at = at + 10).await;
        assert!(matches!(result, Err(Error::Membership)));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_grant_cannot_outlive_the_passport_cohort_even_inside_the_verified_settings() {
    // The passport cohort ends at the first day boundary; the host acts mid-day, so the verified
    // settings (valid for three days) reach past that boundary and only the passport bound can
    // refuse.
    let mut f = fixture_validity(NOW + 86_400, EXPIRY, 3 * 86_400).await;
    let grant = issue_grant(&mut f).await;
    f.clock.0.store((NOW + 3_600) as i64, Ordering::SeqCst);
    let live = Scripted::live(f.clock.clone());
    let result = tampered(&f, grant, NOW + 3_600, live, |g| {
        g.expires_at = NOW + 86_401
    })
    .await;
    assert!(matches!(result, Err(Error::Membership)));
}
