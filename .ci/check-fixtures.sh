#!/usr/bin/env bash
# Check and snapshot the independently pinned native test inputs; nothing here executes them.
# bash and coreutils only (the producers write compact, key-sorted JSON, which is read with grep).
#
#   check-fixtures.sh worker  <retained-dir> <source-commit> <worker.json-sha256> <out>
#       Verified snapshot of the native worker and the SRS. Prints <out>/worker.
#   check-fixtures.sh account <retained-dir> <source-commit> <startup-artifacts.json-sha256> <out>
#       Verified snapshot of the original account artifacts. Prints <out>/input.
#   check-fixtures.sh world   <capture-dir> <group-dir> <worker-out> <out>
#       Verified snapshot of the member-world capture (its directory name is the SHA-256 of
#       member-world.json), the retained circuit group it names and the SRS. Prints <out>.
set -euo pipefail

die() { echo "check-fixtures: $*" >&2; exit 1; }
digest() { sha256sum -- "$1" | cut -d' ' -f1; }
size() { stat -c %s -- "$1"; }
regular() { [[ -f $1 && ! -L $1 ]] || die "not a regular file: $1"; }
# The one 64-hex value after a literal prefix; exactly one match or the check fails.
pick() { # <file> <literal-prefix-regex> <what>
  local found
  found=$(grep -o -- "$2[0-9a-f]\{64\}" "$1" | grep -o '[0-9a-f]\{64\}$' || true)
  [[ $(printf '%s\n' "$found" | grep -c .) -eq 1 ]] || die "$3: expected exactly one value in $1"
  printf '%s' "$found"
}
escape() { printf '%s' "$1" | sed 's/[].[*^$\\]/\\&/g'; }
# Digest the manifest pins for a file name: {"files":{"<name>":{"sha256":"<hex>",...
filesha() { pick "$1" "\"$(escape "$2")\":{\"sha256\":\"" "digest of $2"; }
filebytes() {
  local found
  found=$(grep -o -- "\"$(escape "$2")\":{\"sha256\":\"[0-9a-f]\{64\}\",\"bytes\":[0-9]*" "$1" | grep -o '[0-9]*$' || true)
  [[ $(printf '%s\n' "$found" | grep -c .) -eq 1 ]] || die "bytes of $2: expected exactly one value in $1"
  printf '%s' "$found"
}
keys_of_files() { grep -o '"[^"]*":{"sha256"' "$1" | sed 's/^"//; s/":{"sha256"$//' | LC_ALL=C sort; }
same_set() { [[ $1 == "$2" ]] || die "$3"; }
bounded_copy() { # <source> <target> <max-bytes> <sha256> <message>
  regular "$1"
  (( $(size "$1") <= $3 )) || die "$5: exceeds its input bound"
  mkdir -p "$(dirname "$2")"
  cp -- "$1" "$2"
  [[ $(digest "$2") == "$4" ]] || die "$5: differs from the pinned capture"
}

check_worker() {
  local dir=$1 source=$2 pin=$3 out=$4 meta
  meta="$dir/worker.json"
  regular "$meta"
  (( $(size "$meta") <= 65536 )) || die "worker metadata exceeds its bound"
  [[ $(digest "$meta") == "$pin" ]] || die "worker metadata differs from the independently pinned capture"
  grep -q -F "\"sourceCommit\":\"$source\"" "$meta" || die "worker source identity is unavailable or mismatched"
  grep -q -F "\"version\":1" "$meta" || die "worker metadata version"
  grep -q -F "\"platform\":{\"machine\":\"$(uname -m)\",\"system\":\"$(uname -s)\"}" "$meta" \
    || die "native worker platform is incompatible"
  local worker="$dir/worker" mode bytes sha interpreter
  regular "$worker"
  mode=$(grep -o '"workerMode":[0-9]*' "$meta" | grep -o '[0-9]*$')
  bytes=$(grep -o '"workerBytes":[0-9]*' "$meta" | grep -o '[0-9]*$')
  sha=$(pick "$meta" '"workerSha256":"' 'worker sha256')
  [[ $(printf '%o' "$mode") == "$(stat -c %a -- "$worker")" ]] || die "worker executable mode differs"
  [[ $(size "$worker") == "$bytes" && $(digest "$worker") == "$sha" ]] || die "worker bytes differ from the independently pinned capture"
  interpreter=$(grep -o '"interpreter":"[^"]*"' "$meta" | sed 's/^"interpreter":"//; s/"$//')
  [[ -f $interpreter ]] || die "native interpreter is unavailable"
  local item path want
  while IFS= read -r item; do
    path=${item#\{\"path\":\"}; path=${path%%\"*}
    want=${item##*\"sha256\":\"}; want=${want%%\"*}
    [[ -f $path && $(digest "$path") == "$want" ]] || die "required native runtime bytes are unavailable or mismatched"
  done < <(grep -o '{"path":"[^"]*","sha256":"[0-9a-f]\{64\}"}' "$meta")
  # The artifact list is fixed; only the worker and the SRS are consumed from this capture.
  same_set "$(grep -o '"artifactFiles":{[^}]*}' "$meta" | grep -o '"[^"]*":"' | sed 's/^"//; s/":"$//' | LC_ALL=C sort)" \
    "$(printf '%s\n' circuits.json config.json gather-record-fixture.json keys.json manifest.json setup/g1.dat setup/g2.dat | LC_ALL=C sort)" \
    "unexpected native fixture artifact list"
  # A job takes its own verified snapshot: a later producer cannot change the bytes between
  # validation and native execution.
  mkdir -p "$out/setup"
  cp -- "$worker" "$out/worker"
  [[ $(stat -c %a -- "$out/worker") == "$(stat -c %a -- "$worker")" && $(size "$out/worker") == "$bytes" && $(digest "$out/worker") == "$sha" ]] \
    || die "worker changed during the consuming snapshot"
  local name
  for name in g1.dat g2.dat; do
    bounded_copy "$dir/setup/$name" "$out/setup/$name" $((128 * 1024 * 1024)) \
      "$(grep -o -- "\"setup/$(escape "$name")\":\"[0-9a-f]\{64\}\"" "$meta" | grep -o '[0-9a-f]\{64\}')" "setup/$name"
  done
  printf '%s\n' "$out/worker"
}

check_account() {
  local dir=$1 source=$2 pin=$3 out=$4 meta="$1/startup-artifacts.json"
  regular "$meta"
  (( $(size "$meta") <= 65536 )) || die "startup metadata exceeds its bound"
  [[ $(digest "$meta") == "$pin" ]] || die "startup metadata differs from the independently pinned capture"
  grep -q -F '"version":1,"purpose":"cblc.native-startup-test.v1"' "$meta" || die "account capture purpose"
  grep -q -F "\"sourceCommit\":\"$source\"" "$meta" && grep -q -F "\"accountGenerationCommit\":\"$source\"" "$meta" \
    || die "account capture identity differs"
  local names=(account/config.json account/manifest.json account/circuit.json account/vk.bin account/records.json
    account/ledger-records.json account/setup/g1.dat account/setup/g2.dat init.json account-generation.txt)
  same_set "$(keys_of_files "$meta")" "$(printf '%s\n' "${names[@]}" | LC_ALL=C sort)" "account capture complete file list differs"
  # Every original byte is checked before a destination exists.
  local name
  for name in "${names[@]}"; do
    regular "$dir/$name"
    [[ $(size "$dir/$name") == "$(filebytes "$meta" "$name")" && $(digest "$dir/$name") == "$(filesha "$meta" "$name")" ]] \
      || die "account artifact bytes differ from the pinned capture: $name"
  done
  local manifest="$dir/account/manifest.json" account_pin
  account_pin=$(pick "$meta" '"accountManifestSha256":"' 'account manifest pin')
  [[ $(pick "$dir/account/config.json" '"manifestSha256":"' 'config pin') == "$account_pin" ]] || die "original account config and startup manifest differ"
  [[ $(digest "$manifest") == "$account_pin" ]] || die "original account artifact manifest pin differs"
  for field in '"version":1' '"accountingMode":"account-state-v2"' '"compiler":"1.0.0-beta.26"' '"backend":"5.2.1"' \
    '"verifierTarget":"noir-recursive"' '"hashScheme":"poseidon2-bn254-fixed-128-v1"'; do
    grep -q -F "$field" "$manifest" || die "original account artifact relation or key differs ($field)"
  done
  [[ $(filesha "$meta" account/circuit.json) == "$(pick "$manifest" '"circuitSha256":"' circuit)" \
    && $(filesha "$meta" account/vk.bin) == "$(pick "$manifest" '"vkSha256":"' key)" ]] || die "original account artifact relation or key differs"
  [[ $(grep -o '"name":"g[12]\.dat"' "$manifest" | LC_ALL=C sort | tr -d '\n') == '"name":"g1.dat""name":"g2.dat"' ]] \
    || die "original account setup list differs"
  local setup_name setup_sha setup_bytes
  for setup_name in g1.dat g2.dat; do
    setup_sha=$(grep -o -- "\"name\":\"$(escape "$setup_name")\"[^}]*\"sha256\":\"[0-9a-f]\{64\}\"" "$manifest" | grep -o '[0-9a-f]\{64\}')
    setup_bytes=$(grep -o -- "\"name\":\"$(escape "$setup_name")\"[^}]*\"bytes\":[0-9]*" "$manifest" | grep -o '[0-9]*$')
    [[ $(filesha "$meta" "account/setup/$setup_name") == "$setup_sha" && $(filebytes "$meta" "account/setup/$setup_name") == "$setup_bytes" ]] \
      || die "original account setup linkage differs"
  done
  grep -q -x -E "$source" <(sed -n 1p "$dir/account-generation.txt") \
    && [[ $(sed -n 2p "$dir/account-generation.txt") =~ ^[0-9a-f]{64}\ \ package-lock\.json$ && $(wc -l < "$dir/account-generation.txt") -eq 2 ]] \
    || die "original account generation identity differs"
  # Only the unsigned consumer path configuration is derived; all ten capture files stay
  # byte-identical, and no key, proof or statement is rebuilt.
  mkdir -p "$out/capture" "$out/input"
  for name in "${names[@]}"; do
    bounded_copy "$dir/$name" "$out/capture/$name" 134217728 "$(filesha "$meta" "$name")" "account artifact $name"
  done
  cp -- "$meta" "$out/capture/startup-artifacts.json"
  printf '{"directory":"%s","manifestSha256":"%s"}' "$(cd "$out/capture/account" && pwd -P)" "$account_pin" > "$out/input/config.json"
  printf '%s\n' "$(cd "$out/input" && pwd -P)"
}

check_world() {
  local capture=$1 group=$2 worker_out=$3 out=$4 world="$1/member-world.json" want
  regular "$world"
  want=$(basename -- "$(cd "$capture" && pwd -P)")
  [[ $(digest "$world") == "$want" ]] || die "member-world.json is not the pinned capture (the directory name is its digest)"
  local name
  # Every capture file named by the manifest, then the retained group it was proved under.
  mkdir -p "$out/setup"
  for name in world.json activation.json pin-spend.json ledger-policy.json; do
    bounded_copy "$capture/$name" "$out/$name" $((16 * 1024 * 1024)) "$(filesha "$world" "$name")" "capture file $name"
  done
  cp -- "$world" "$out/member-world.json"
  [[ $(digest "$group/manifest.json") == "$(pick "$world" '"manifestSha256":"' 'group manifest')" ]] \
    || die "group is not the one the member world was proved under"
  for name in manifest.json circuits.json keys.json; do
    bounded_copy "$group/$name" "$out/$name" $((64 * 1024 * 1024)) "$(filesha "$world" "$name")" "group file $name"
  done
  for name in g1.dat g2.dat; do
    bounded_copy "$worker_out/setup/$name" "$out/setup/$name" $((128 * 1024 * 1024)) "$(filesha "$world" "setup/$name")" "SRS $name"
  done
  # The group directory is this snapshot ("." rebased onto it by the consumers).
  printf '{"directory":".","manifestSha256":"%s"}' "$(pick "$world" '"manifestSha256":"' 'group manifest')" > "$out/config.json"
  printf '%s\n' "$(cd "$out" && pwd -P)"
}

case "${1:-}" in
  worker) [[ $# -eq 5 ]] || die "usage: worker <dir> <source> <sha256> <out>"; check_worker "$2" "$3" "$4" "$5" ;;
  account) [[ $# -eq 5 ]] || die "usage: account <dir> <source> <sha256> <out>"; check_account "$2" "$3" "$4" "$5" ;;
  world) [[ $# -eq 5 ]] || die "usage: world <capture> <group> <worker-out> <out>"; check_world "$2" "$3" "$4" "$5" ;;
  *) die "usage: worker|account|world ..." ;;
esac
