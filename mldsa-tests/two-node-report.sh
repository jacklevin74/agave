#!/usr/bin/env bash
# Two-node cluster report: a live two-validator Alpenglow cluster on this
# build with every X1 gate on (LocalCluster, local-cluster test
# test_mldsa_slot_signatures_two_nodes), covering what the single-node
# feature report has to SKIP: mutual replay of ML-DSA-signed blocks, an
# anchored leader's blocks without a valid slot signature rejected by the
# peer, and an anchor rotation K1 -> K2 with the one-block key switch.
# Judged into one table (id | check | PASS/FAIL/SKIP | detail).
# With --nodes 3 (or three-node-report.sh) it runs the three-node test
# test_mldsa_slot_signatures_three_nodes instead (40/40/20 stake; node 2
# without an ML-DSA key, anchored to a key it does not have).
# See mldsa-tests/FEATURE-REPORT.md (sections 4 and 5).
#
# Usage: mldsa-tests/two-node-report.sh [--nodes 2|3] [--out-dir DIR] [--no-build] [--no-unit]
#   --nodes N      2 (default) or 3
#   --out-dir DIR  where the report goes (default <repo>/../reports)
#   --no-build     do not run cargo (use the test binaries already built)
#   --no-unit      skip the supporting (non-live) ledger unit-test row
# Environment:
#   X1_TWO_NODE_LEDGERS  cluster ledgers root (default <repo>/../ledger-2node,
#                        with --nodes 3 <repo>/../ledger-3node); each run uses
#                        <root>/<stamp>-cluster, deleted on exit
#   X1_TWO_NODE_TICK_US  two nodes: PoH tick length in us (default 9375: 600 ms
#                        slots); the three-node test keeps every feature on
#                        (200 ms slots)
#   X1_MLDSA_BUILD_ENV   optional file sourced before cargo (toolchain env)
# Exit status: 0 only if no check FAILed (SKIPs allowed).
#
# The cluster uses its own ports (LocalCluster test port range, from 2000)
# and never touches a validator started with start-validator.sh. Builds are
# incremental test builds (nice -n 15, -j 4). Validator keys are generated
# in memory by the test; the ML-DSA keys are fixed test seeds.
set -uo pipefail
. "$(dirname "$0")/lib/common.sh"

OUT_DIR="$(cd "$REPO/.." && pwd)/reports"
BUILD=1
UNIT=1
NODES=2
while [ $# -gt 0 ]; do
  case $1 in
    --nodes) NODES=$2; shift 2 ;;
    --out-dir) OUT_DIR=$2; shift 2 ;;
    --no-build) BUILD=0; shift ;;
    --no-unit) UNIT=0; shift ;;
    -h|--help) sed -n '2,34p' "$0"; exit 0 ;;
    *) echo "unknown argument $1"; exit 2 ;;
  esac
done
case $NODES in
  2) NAME=two-node; TEST=test_mldsa_slot_signatures_two_nodes; ROWS_VAR=X1_TWO_NODE_REPORT
     : "${X1_TWO_NODE_LEDGERS:=$(cd "$REPO/.." && pwd)/ledger-2node}" ;;
  3) NAME=three-node; TEST=test_mldsa_slot_signatures_three_nodes; ROWS_VAR=X1_THREE_NODE_REPORT
     : "${X1_TWO_NODE_LEDGERS:=$(cd "$REPO/.." && pwd)/ledger-3node}" ;;
  *) echo "--nodes must be 2 or 3"; exit 2 ;;
esac
STAMP=$(date +%Y%m%d-%H%M%S)
mkdir -p "$OUT_DIR"
REPORT="$OUT_DIR/$NAME-report-$STAMP.md"
RUN_ROOT="$X1_TWO_NODE_LEDGERS/runs"
S="$RUN_ROOT/$STAMP"       # raw output (test log, check rows); last 3 runs kept
FARF="$X1_TWO_NODE_LEDGERS/$STAMP-cluster"   # cluster ledgers; deleted on exit
mkdir -p "$S" "$FARF"
ls -1d "$RUN_ROOT"/2* 2>/dev/null | sort | head -n -3 | xargs -r rm -rf
CHECKS="$S/checks.jsonl"; : > "$CHECKS"
TEST_PID=
cleanup() {
  if [ -n "$TEST_PID" ] && kill -0 "$TEST_PID" 2>/dev/null; then
    kill "$TEST_PID" 2>/dev/null; sleep 5; kill -9 "$TEST_PID" 2>/dev/null
  fi
  rm -rf "$FARF"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
log() { echo "[$(date -u +%T)] $*" | tee -a "$S/run.log"; }

FEATURES=(--features agave-unstable-api,dev-context-only-utils)
cargo_env() {
  [ -n "${X1_MLDSA_BUILD_ENV:-}" ] && . "$X1_MLDSA_BUILD_ENV"
  export CARGO_TARGET_DIR=$X1_MLDSA_TARGET_DIR
}
# Executable path of a cargo test target: built incrementally, or with
# --no-build the newest one already in the target dir (glob $2).
test_exe() {
  local pkg=$1 glob=$2; shift 2
  if [ "$BUILD" = 0 ]; then
    ls -1t "$X1_MLDSA_TARGET_DIR"/debug/deps/$glob 2>/dev/null | grep -v '\.d$' | head -1
    return
  fi
  ( cargo_env; cd "$REPO" || exit 1
    nice -n 15 ${X1_MLDSA_BUILD_LOCK:+flock "$X1_MLDSA_BUILD_LOCK"} \
      cargo test -j 4 -p "$pkg" "${FEATURES[@]}" "$@" --no-run \
      --message-format=json 2>>"$S/build.log" \
      | python3 -c 'import sys,json
for l in sys.stdin:
    try: m=json.loads(l)
    except Exception: continue
    if m.get("reason")=="compiler-artifact" and m.get("executable"): print(m["executable"])' | tail -1 )
}

log "$NAME report $STAMP; raw output in $S"
log "building the local-cluster test (incremental) ..."
LC_EXE=$(test_exe solana-local-cluster 'mldsa_slot_signatures-*' --test mldsa_slot_signatures)
[ -x "$LC_EXE" ] || { log "cannot build/find the mldsa_slot_signatures test binary (see $S/build.log)"; exit 2; }
UNIT_EXE=
if [ "$UNIT" = 1 ]; then
  log "building the solana-ledger unit tests (incremental) ..."
  UNIT_EXE=$(test_exe solana-ledger 'solana_ledger-*' --lib)
fi

log "running the $NAME cluster test $TEST (ledgers in $FARF; ~3-10 min) ..."
T0=$(date +%s)
( cd "$REPO" && export "$ROWS_VAR=$CHECKS" && FARF_DIR="$FARF" \
    exec nice -n 10 "$LC_EXE" "$TEST" --exact --nocapture \
    --test-threads=1 ) > "$S/test.log" 2>&1 &
TEST_PID=$!
wait "$TEST_PID"; TEST_RC=$?; TEST_PID=
log "cluster test exited $TEST_RC after $(( $(date +%s) - T0 )) s"

UNIT_RC=skip
if [ "$UNIT" = 1 ]; then
  if [ -x "$UNIT_EXE" ]; then
    log "running the ledger replay unit tests (supporting, not live) ..."
    ( cd "$REPO/ledger" && nice -n 10 "$UNIT_EXE" mldsa_slot_signature --test-threads=2 ) \
      > "$S/unit.log" 2>&1
    UNIT_RC=$?
  else
    UNIT_RC=nobuild
  fi
fi

python3 "$MLDSA_TESTS_DIR/py/two_node_report.py" --dir "$S" --out "$REPORT" \
  --meta "$(printf '{"stamp":"%s","test_rc":"%s","unit_rc":"%s","commit":"%s","tick_us":"%s","nodes":"%s"}' \
    "$STAMP" "$TEST_RC" "$UNIT_RC" "$(git -C "$REPO" rev-parse --short HEAD)" \
    "${X1_TWO_NODE_TICK_US:-9375}" "$NODES")"
RC=$?
echo "report: $REPORT"
exit $RC
