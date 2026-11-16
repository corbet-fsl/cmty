# Coverage

CI runs one gate, `ccid coverage run`, configured by the `[coverage]` table of
`.ci/ccid.toml`. One nightly `cargo llvm-cov` execution (workspace, all features,
branch instrumentation) writes the raw JSON, LCOV and annotated text reports; the
`source` gate requires every emitted production line and branch to have a nonzero
counter (100% of both), cross-checking the three reports of the same execution (emitted
line and branch inventories, summaries and the annotated text report; missing, duplicate or
empty evidence refuses). A source file that never reaches the report is not seen by this gate:
ccid's `require_sources` exists only on the `totals` gate, which demands exact raw LLVM totals
and so cannot coexist with an approved exclusion. Test-only files inside `src/` are named
`unit.rs`/`testkit.rs` (not `tests.rs`) so they are measured like any source.
Only test harness files (`tests/` and `tests.rs`) are omitted from the measured
source; their actual round trips still execute. The native Balance fixtures
(`CBLC_BB`, `CBLC_PROOF_DIRECTORY`) are the retained, independently pinned CI inputs of
the same execution. The reports are retained as job artifacts, also on failure.

A configured gate is not a coverage result.

## Approved exclusions

Production source is otherwise never excluded. Each exclusion below is a
`[[coverage.exclusions]]` entry in `.ci/ccid.toml` pinned by the exact source line and
the SHA-256 of its file; any edit to the file or line invalidates it for review.

Approved by the manager on 2026-11-16, unreachable by type:

- `src/community/accounting.rs:95` (`_ => Error::Storage` in `account_shutdown`):
  `cgts::Gatekeeper::account_shutdown` returns an error only as `Error::Disabled`.
- `src/community/accounting.rs:243` (`_ => return Err(Error::Reconcile)` in
  `publish_account`): the host account owner answers each publication request only with
  its matching response.

Unreachable defensive guards of the admin-board, root-issuance, succession and
authority code, ruled unreachable by an independent arbiter (2026-11-16) and approved
by the manager; each `[[coverage.exclusions]]` entry in `.ci/ccid.toml` carries its proof
(dependency crate, locked revision, path:line and sha256 of the source it was read from)
in its reason and pins the sha256 of the cmty files it depends on:
`src/community/root_board.rs` (165, 166), `src/community/root_issuance.rs` (46, 48, 50, 98),
`src/community/root_issuance/begin.rs` (48), `src/community/root_issuance/finish.rs`
(29, 50, 71), `src/community/accounting/succession.rs` (41, 42, 47, 48) and
`src/community/accounting/authority.rs` (91, 92, 103, 107, 115, 133, 135-138, 140, 141,
149-151, 153, 154, 156, 216 (first operand), 217-219, 221, 225, 305, 306).

`src/community/accounting/pin_change.rs` (89 else arm, 90): cgts answers the pin-change
host request only with the matching response variant (dispatch in cgts `src/account.rs`).

The guards of `src/community/accounting/enrollment.rs`, `lifecycle.rs`, `publication.rs`,
`settlement.rs` and `settlement/current.rs` ruled unreachable by the same arbiter
(response-variant mismatch arms the real owner never returns, and defensive re-checks
under a held guard) are the remaining `[[coverage.exclusions]]` entries of `.ci/ccid.toml`;
each entry's reason names its proof and each pins the sha256 of the files it depends on.
