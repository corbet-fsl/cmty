//! The host's last Balance publication through this community (L20261114e, P2).
use super::*;

/// The host's last Balance publication through this community and whether a revocation
/// flush has advanced the policy epoch since (which invalidates that publication). The slot
/// builder repeats the publication once per such advance, instead of refusing every slot
/// until the host's next maintenance. Flushes set `revoked` and completed publications clear
/// it, both while the Policy owner is held, so they never interleave; `balance_due` takes the
/// flag without the owner, which only decides which build makes the one repeat.
#[derive(Default)]
pub(in crate::community) struct BalanceMemory {
    last: Option<(String, PublicationKind)>,
    revoked: bool,
}

impl<S: Storage, M, L, C, G, A, R, P, K> Community<S, M, L, C, G, A, R, P, K> {
    fn balance_memory(&self) -> std::sync::MutexGuard<'_, BalanceMemory> {
        // Two plain fields, never left half written: a poisoned lock keeps its value.
        self.balance
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// A revocation flush advanced the policy epoch (the Policy owner is held).
    pub(in crate::community) fn balance_revoked(&self) {
        self.balance_memory().revoked = true;
    }

    /// A Balance publication through this community completed (the Policy owner is held):
    /// it is current, and a host publication (`Some`) is the one to repeat from now on.
    pub(super) fn balance_published(&self, period_key: &str, kind: Option<PublicationKind>) {
        let mut memory = self.balance_memory();
        memory.revoked = false;
        if let Some(kind) = kind {
            memory.last = Some((period_key.to_owned(), kind));
        }
    }

    /// The publication to repeat once after a revocation, taken by exactly one caller.
    pub(super) fn balance_due(&self) -> Option<(String, PublicationKind)> {
        let mut memory = self.balance_memory();
        if !std::mem::take(&mut memory.revoked) {
            return None;
        }
        memory.last.clone()
    }
}
