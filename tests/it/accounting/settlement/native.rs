//! The capture's own native ledger (member-world, original authenticated extension group and
//! activation proof); no holder or member claim. It is built by the member-world loader so every
//! test here and the member-world replays share ONE fixture family.
use super::*;
use crate::support::member_world::MemberWorld;

pub(super) fn ledger(
    trust: AdmissionTrust,
    store: MemoryStore,
) -> AccountLedger<NativeAccountVerifier> {
    super::super::world::world_ledger(&MemberWorld::load(), trust, store)
}
