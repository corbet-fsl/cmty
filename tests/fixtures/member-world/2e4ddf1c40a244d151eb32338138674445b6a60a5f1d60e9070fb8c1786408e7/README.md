# Native member world: example at 1799971200

Producer: cblc 040a257129d03ca232c1b6322ae213ec8c6b3311, tests/native-member-world.mts with examples/member_world_issuer.rs.
Regenerate: bash .ci/member-world.sh --community example --now 1799971200 --members 070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707,ac27e3e93e00628f88cdca82f368197d89f834c71005b851b167209c41fad80727c0f99952a9a4bf9151ce9a4e1b425d,090909090909090909090909090909090909090909090909090909090909090909090909090909090909090909090909 --pin-member 1 --pin-field restricted-field --pin-expected 79a96c28326bf7b4a02ec500a7b48b9e56d4052a32ca271e1831cee2cd199fa6:1 --pin-replacement d44b78ad45e5eefa36f155d8fe7402a20bbd135d92461d6ab161e2c5c9a90e3a --record-period 100 --deposit --group /home/richc/agents/scratch/opus-proofworld/groups/a8a4689
(needs CI_COMMIT_SHA and ARTIFACT_ROOT; the tools of .ci/record-epoch.sh). Proofs are not reproducible bytes: a rerun is a new capture under a new digest.
Pin: this directory name is the SHA-256 of member-world.json, which lists every other file with its SHA-256.
A consumer may store the capture without setup/: member-world.json still pins setup/g1.dat and setup/g2.dat by SHA-256 (the files of
cblc circuits/extensions/setup-lock.json), so the SRS taken from the setup lock is authenticated under the same digest; no second digest exists.

## Install the same ledger
- AccountLedgerPolicy: ledger-policy.json. ExtensionPolicy: member-world.json "extension". Trust: community "example", policy digest base64url([3;32]).
- Artifacts: config.json (directory "." is this capture; rebase it), manifest 73d26cccb5d835ab0101c3910d30c8e554c332e6514c69eab784a6abf9c7809d, native worker CBLC_BB.
- Activation: activation.json "activation" {account, proof} (owner index 0 genesis).
- Enrollment: admit root world.json enrollment.root at slot 20833 (checkpoint period 86400 s) through the trusted checkpoint path; the real enrollment flow cannot produce this root.
- Keys: operator Ed25519 seed [9;32], certificate issuer P-256 scalar [3;32] (identity [0x1d;32], period from 1), Policy key seed [1;32], device seed [2;32] signs every AccountRequest and RecipientRequest.

## Members (world.json "members", in owner index order)
- ownerIndex 0 (activation owner): pseudonym 070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707, fixture member 7 (root and recipient seed [7;32])
- ownerIndex 1: pseudonym ac27e3e93e00628f88cdca82f368197d89f834c71005b851b167209c41fad80727c0f99952a9a4bf9151ce9a4e1b425d, fixture member 8 (root and recipient seed [8;32])
- ownerIndex 2: pseudonym 090909090909090909090909090909090909090909090909090909090909090909090909090909090909090909090909, fixture member 9 (root and recipient seed [9;32])

## Replay
- Genesis applies: members[i].apply.request (signed AccountRequest) with members[i].genesis.update, at a clock in [1799971200, 1799971210).
- Recipients: members[i].recipient.request (signed RecipientRequest), valid 100 s from its issuedAt; then a record epoch can be prepared.
- Pin spend: pin-spend.json are the exact evidence bytes for verify_completed_pin_change of the change in world.json pinChange.change (member index 1); clock >= acceptance.acceptedAt.
- Record epoch of this producer: world.json recordEpoch (policy epoch 1, period 100 s), with one natively checked record-epoch proof.
- Deposit: world.json deposit {deposit, proof} (ownerIndex 0 punished a contact of ownerIndex 2; release epoch 179997123, delay 10 s). The producer activated daily settlement on the fresh ledger right after init (it refuses a ledger that already holds an account, so a consumer reconciles settlement before replaying any apply) and staged it at 1799971230 (period 100 s, incarnation native-member-world, its own RSA key). A consumer builds its own SettlementSubmission: pass via IssueSettlementPass, token proof under its key, then StageSettlement at a clock >= 1799971230.
