#!/usr/bin/env bash
set -euo pipefail
# Merge stderr into the captured stdout stream: Crow preserves stdout only,
# and cargo/node diagnostics go to stderr (a silent exit 101 is undiagnosable).
exec 2>&1

export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}"
export CARGO_TERM_COLOR="${CARGO_TERM_COLOR:-always}"
export CARGO_HTTP_USER_AGENT="${CARGO_HTTP_USER_AGENT:-dependency-ci}"
export CARGO_NET_GIT_FETCH_WITH_CLI="${CARGO_NET_GIT_FETCH_WITH_CLI:-true}"

python3 -B .ci/test-resolve-dependencies.py

rustc --version
echo "STAGE: fmt"
bash .ci/update-our-crates.sh
cargo fmt --all --check
echo "STAGE: pins-test"
node --test .github/check-pins.test.mjs
echo "STAGE: metadata"
cargo metadata --locked --format-version 1 > dependency-metadata.json
echo "STAGE: pins-check"
node .github/check-pins.mjs dependency-metadata.json
echo "STAGE: clippy"
cargo clippy --locked --all-targets -- -D warnings
echo "STAGE: licenses"
cargo metadata --locked --format-version 1 | python3 -c 'import json,sys; d=json.load(sys.stdin); json.dump([{k:p.get(k) for k in ("name","version","license","source")} for p in d["packages"]],sys.stdout,indent=2)' > dependency-licenses.json
echo "STAGE: test"
# Genuine original native artifacts are test inputs, not member/account proofs.
# Reuse only the independently pinned retained producer; never provision runtimes.
fixture_cache_root="${CI_CACHE_ROOT:-$HOME/.cache}"
fixture_snapshot="$(mktemp -d)"
trap 'rm -rf -- "$fixture_snapshot"' EXIT
CBLC_BB="$(python3 -B .ci/check-record-fixture.py \
  --directory "$fixture_cache_root/ccid-cached/08a9478e457e604aa31f9a54/release-artifacts/gather-record-fixture-retained/23cf333ef4c1bb9acc401e3cf448528978d960fe793dbcc50da7a1ef54f6b212" \
  --source 62324819462d67a39f71e41216967a2b1e1600ce \
  --metadata-sha256 23cf333ef4c1bb9acc401e3cf448528978d960fe793dbcc50da7a1ef54f6b212 \
  --output "$fixture_snapshot/record")"
CBLC_PROOF_DIRECTORY="$(python3 -B .ci/check-account-fixture.py \
  --directory "$fixture_cache_root/ccid-cached/08a9478e457e604aa31f9a54/release-artifacts/native-startup-fixture-retained/f0731b7c62ff034c79965fa0c9016bf16b3fd5c2e38f32409cfa00682acb1407" \
  --source 62324819462d67a39f71e41216967a2b1e1600ce \
  --metadata-sha256 f0731b7c62ff034c79965fa0c9016bf16b3fd5c2e38f32409cfa00682acb1407 \
  --record-manifest "$fixture_snapshot/record/manifest.json" \
  --output "$fixture_snapshot/account")"
export CBLC_BB CBLC_PROOF_DIRECTORY
cargo test --locked --no-fail-fast

echo "STAGE: first-party"
python3 .github/check-first-party.py

echo "STAGE: coverage"
# One instrumented execution on the nightly toolchain; the [coverage] table of .ci/ccid.toml
# holds the flags, the approved exclusions and the gates (100% lines and branches).
ccid coverage run
echo "STAGE: coverage-soft"
python3 .github/check-coverage.py coverage.json || true
cp coverage.json coverage.lcov coverage.txt "$ARTIFACT_ROOT/"
echo "STAGE: done"
