# Native member world (real-prover capture)

A genuine member-bearing native account world, from the real prover (bb 5.2.1) and cblc's account
service: an enrollment of three fictional members, every genesis proved, signed apply requests with
acceptances and certificates, signed record recipient requests, one record epoch with a natively
checked record-epoch proof, one completed pin spend (request, acceptance, extended effect), and one
verified native deposit staged under daily settlement. Nothing is faked or reconstructed. The
capture's own `README.md` is the producer's description, including the exact regenerate command and
the replay recipe; this file adds the consumer side.

## What is fixed

| | |
|---|---|
| producer | cblc `040a257129d03ca232c1b6322ae213ec8c6b3311` (`sourceCommit` and `command` in `member-world.json`) |
| community | `example` |
| NOW | `1799971200`, checkpoint slot `20833`; genesis statements accept a clock in [NOW, NOW+10) only |
| ledger | `ledger-policy.json`; maxAuthorizationSeconds 100, checkpoint period 86400 |
| extension / account policy | `member-world.json` (`extension`, `policy`); the proofs bind them |
| circuit group | cblc a8a4689, manifest sha256 `73d26ccc...`, byte-identical to the group pinned in cvld `tools/g5-account-config.py` |
| seeds | policy key 1, operator 9, certificate issuer (P-256) 3, device 2 (signs every request); members are fixture numbers 7..9 |
| members | ownerIndex 0 `[7;48]`, 1 the fixture passport `ac27e3e9...` (the pin spender), 2 `[9;48]`; a door grant must carry exactly these pseudonyms |
| pin spend | `restricted-field`, pin `79a96c28...` revision 1 to `d44b78ad...` (`b"false"`, salt `[11;32]`) |
| deposit | ownerIndex 0 punished a contact of ownerIndex 2; release epoch 179997123, staged at 1799971230 under daily settlement with period 100 (the record period; cblc requires both equal) |

The directory name `2e4ddf1c40a244d151eb32338138674445b6a60a5f1d60e9070fb8c1786408e7` is sha256(member-world.json); `MemberWorld::load()` authenticates every
other file against the digest list in that manifest.

Stored here: `manifest.json`, `circuits.json`, `keys.json` (the native verifier needs them; about 1.8 MB), all digest-checked by `load()`. NOT stored: `setup/g1.dat` and `g2.dat` (the 80 MB SRS); `member-world.json` still pins them, and `MemberWorld::check_setup(dir)` checks the copy the native tests already use (cmty: `CBLC_PROOF_DIRECTORY/../../record/setup`). `config.json` has directory "." and must be rebased onto a directory holding the group plus this capture.

## Door requirements

- Admit `world.json` `enrollment.root` at the slot above through the trusted checkpoint path
  (cgts `HostRequest::VerifiedCheckpoint`); the real enrollment flow cannot reproduce that root.
- Run the door clock inside [NOW, NOW+10) while applying the genesis requests.
- Daily settlement installs only on an empty ledger: install it before replaying any genesis.
- A deposit stages only for a recipient (ownerIndex 2) that holds an account, and the pass needs the
  passing member's account (ownerIndex 0): replay both geneses first.

## Regenerate

See the capture's `README.md` (`bash .ci/member-world.sh ...` in cblc, through heavy-slot, about 10 minutes
with the deposit). Proofs are not byte-reproducible: a rerun is a new capture under a new digest; replace the
directory and `WORLD_DIGEST`.

## Env the tests need

The loader test needs none. The replay tests (`tests/it/accounting/world.rs`) need `CBLC_BB` (the
`record/worker` binary, not `bb`) and `CBLC_PROOF_DIRECTORY` (the legacy account verifier and the SRS beside it).
