# Native member world (real-prover capture)

A genuine member-bearing native account world, from the real prover (bb 5.2.1) and cblc's account
service: an enrollment of three fictional members, every genesis proved, signed apply requests with
acceptances and certificates, signed record recipient requests, one record epoch with a natively
checked record-epoch proof, and one completed pin spend (request, acceptance, extended effect).
Nothing is faked or reconstructed. `PRODUCER.md` is the producer's own description, including the
exact regenerate command and the replay recipe; this file adds the consumer side.

## What is fixed

| | |
|---|---|
| community | `example` |
| NOW | `1799971200`, checkpoint slot `20833`; genesis statements accept a clock in [NOW, NOW+10) only |
| ledger | `ledger-policy.json`; maxAuthorizationSeconds 100, checkpoint period 86400 |
| extension / account policy | `member-world.json` (`extension`, `policy`); the proofs bind them |
| circuit group | cblc a8a4689, manifest sha256 `73d26ccc...`, byte-identical to the group pinned in cvld `tools/g5-account-config.py` |
| seeds | policy key 1, operator 9, certificate issuer (P-256) 3, device 2 (signs every request); members are fixture numbers 7..9 |
| pseudonyms | fixed in `member-world.json` `members[].pseudonym`; a door grant must carry exactly these |

The directory name `cb8c883d2082a56bc983ac7a7c03f9a756fec0b3f42cd7c5ec13df419ee0c85d` is sha256(member-world.json); `MemberWorld::load()` authenticates every
other file against the digest list in that manifest.

The circuit group (circuits, keys, setup, 80 MB) is not copied here. It is the existing retained group;
`MemberWorld::check_group(dir)` checks its `manifest.json` against the capture. `config.json` has
directory "." and must be rebased onto a directory holding the group plus this capture.

## Door requirements

- Admit `world.json` `enrollment.root` at the slot above through the trusted checkpoint path
  (cgts `HostRequest::VerifiedCheckpoint`); the real enrollment flow cannot reproduce that root.
- Run the door clock inside [NOW, NOW+10) while applying the genesis requests.

## Regenerate

See `PRODUCER.md` (`bash .ci/member-world.sh ...` in cblc, through heavy-slot, about 7 minutes). Proofs are
not byte-reproducible: a rerun is a new capture under a new digest; replace the directory and `WORLD_DIGEST`.

## Env the tests need

The loader test needs none. Ledger-level tests need `CBLC_BB` (the `record/worker` binary, not `bb`) and the retained group.
