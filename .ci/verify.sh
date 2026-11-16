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
# Reuse only independently pinned retained producers; never provision runtimes. The checks and
# snapshots are .ci/check-fixtures.sh (bash); each job takes its own verified copy.
# The retained producers live under the runner's cache root; a job run from another state root
# (CI_CACHE_ROOT is then only writable job state) finds them at CI_FIXTURE_ROOT or the shared
# /caches/cargo of this host. The first root that holds them wins.
retained=""
for fixture_cache_root in "${CI_FIXTURE_ROOT:-}" "${CI_CACHE_ROOT:-}" "$HOME/.cache" /caches/cargo; do
  candidate="$fixture_cache_root/ccid-cached/08a9478e457e604aa31f9a54/release-artifacts"
  if [ -n "$fixture_cache_root" ] && [ -d "$candidate/gather-record-fixture-retained" ]; then
    retained="$candidate"
    break
  fi
done
[ -n "$retained" ] || { echo "verify: retained fixtures not found (set CI_FIXTURE_ROOT)" >&2; exit 2; }
fixture_snapshot="$(mktemp -d)"
trap 'rm -rf -- "$fixture_snapshot"' EXIT
# The native worker and the SRS: the retained producer of the circuit group's source commit.
CBLC_BB="$(bash .ci/check-fixtures.sh worker \
  "$retained/gather-record-fixture-retained/5ea7c6c09205cc9b2c8473b515c67ffb0908f72847ebbc05fad30f5b9db0dabd" \
  a8a4689889a33c8edd0186ba64f5d65bd2a47e97 \
  5ea7c6c09205cc9b2c8473b515c67ffb0908f72847ebbc05fad30f5b9db0dabd \
  "$fixture_snapshot/worker")"
CBLC_PROOF_DIRECTORY="$(bash .ci/check-fixtures.sh account \
  "$retained/native-startup-fixture-retained/f0731b7c62ff034c79965fa0c9016bf16b3fd5c2e38f32409cfa00682acb1407" \
  62324819462d67a39f71e41216967a2b1e1600ce \
  f0731b7c62ff034c79965fa0c9016bf16b3fd5c2e38f32409cfa00682acb1407 \
  "$fixture_snapshot/account")"
# The member world: the committed capture (its directory is pinned by WORLD_DIGEST in the loader)
# plus the retained circuit group it was proved under. Its manifest digest is checked against the capture.
world_digest="$(grep -o 'WORLD_DIGEST: &str = "[0-9a-f]\{64\}"' tests/it/support/member_world.rs | grep -o '[0-9a-f]\{64\}')"
CBLC_MEMBER_WORLD="$(bash .ci/check-fixtures.sh world \
  "tests/fixtures/member-world/$world_digest" \
  "$retained/a8a4689889a33c8edd0186ba64f5d65bd2a47e97/artifact-conformance" \
  "$fixture_snapshot/worker" \
  "$fixture_snapshot/world")"
export CBLC_BB CBLC_PROOF_DIRECTORY CBLC_MEMBER_WORLD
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
