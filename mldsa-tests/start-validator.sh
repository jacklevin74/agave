#!/usr/bin/env bash
# Start one long-running local ML-DSA validator (solana-test-validator from
# this branch's release build) in a tmux session, with every X1 gate active
# at genesis, the verify-example programs loaded at genesis and an ML-DSA-87
# validator identity key (--mldsa-identity). Consensus: Alpenglow (Votor)
# from genesis, the only mode in which v4.5 roots slots (TowerBFT cluster
# support was removed upstream; docs/mldsa/ALPENGLOW-PORT.md Q9).
#
# Usage: mldsa-tests/start-validator.sh
#   Refuses to start if the validator it manages (pid file in the ledger) is
#   already running, if the tmux session exists, or if the RPC port is taken.
#   Restarting on an existing ledger resumes it (genesis-only settings such as
#   the programs are then ignored by the validator); delete the ledger dir
#   yourself for a fresh chain (it holds keypairs: never publish it).
#   Stop with mldsa-tests/stop-validator.sh.
#
# Env (all optional):
#   X1_LOCAL_LEDGER        ledger dir (default: <repo>/../ledger-local)
#   X1_LOCAL_TMUX          tmux session name (default: agave-validator)
#   X1_LOCAL_RPC_PORT      RPC port (default 18899; websocket = RPC port + 1). Not the
#                          standard 8899/8000, so a validator of a real cluster on the
#                          same host is never hit (external audit)
#   X1_LOCAL_FAUCET_PORT   faucet port (default 9900)
#   X1_LOCAL_GOSSIP_PORT   gossip port (default 18000)
#   X1_LOCAL_DYNAMIC_PORTS dynamic port range (default 18002-18100)
#   X1_LOCAL_LIMIT_LEDGER  --limit-ledger-size, data shreds kept (default 100000)
#   X1_LOCAL_VALIDATOR_BIN validator binary (default target/release/solana-test-validator)
set -euo pipefail
. "$(dirname "$0")/lib/common.sh"

: "${X1_LOCAL_LEDGER:=$(cd "$REPO/.." && pwd)/ledger-local}"
: "${X1_LOCAL_TMUX:=agave-validator}"
: "${X1_LOCAL_RPC_PORT:=18899}"
: "${X1_LOCAL_FAUCET_PORT:=9900}"
: "${X1_LOCAL_GOSSIP_PORT:=18000}"
: "${X1_LOCAL_DYNAMIC_PORTS:=18002-18100}"
: "${X1_LOCAL_LIMIT_LEDGER:=100000}"
: "${X1_LOCAL_VALIDATOR_BIN:=$VALIDATOR_BIN}"

LEDGER=$X1_LOCAL_LEDGER
PIDFILE="$LEDGER/local-validator.pid"
KEYS="$LEDGER/keys"
IDKEY="$KEYS/mldsa-identity.json"
LOCAL_URL="http://127.0.0.1:$X1_LOCAL_RPC_PORT"

for b in "$X1_LOCAL_VALIDATOR_BIN" "$MLDSA_CLI"; do
  [ -x "$b" ] || { echo "missing $b (build it: mldsa-tests/build.sh)"; exit 2; }
done
command -v tmux >/dev/null || { echo "tmux not found"; exit 2; }

if [ -f "$PIDFILE" ]; then
  pid=$(cat "$PIDFILE")
  if kill -0 "$pid" 2>/dev/null && tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null | grep -qF -- "--ledger $LEDGER "; then
    echo "already running: pid $pid (ledger $LEDGER, tmux session $X1_LOCAL_TMUX, RPC $LOCAL_URL)"
    exit 1
  fi
  rm -f "$PIDFILE" # stale
fi
if tmux has-session -t "=$X1_LOCAL_TMUX" 2>/dev/null; then
  echo "tmux session $X1_LOCAL_TMUX exists (validator exited? inspect it, then: tmux kill-session -t $X1_LOCAL_TMUX)"
  exit 1
fi
if curl -s -m 2 "$LOCAL_URL" >/dev/null 2>&1 || (exec 3<>"/dev/tcp/127.0.0.1/$X1_LOCAL_RPC_PORT") 2>/dev/null; then
  echo "port $X1_LOCAL_RPC_PORT is in use; refusing to start"
  exit 1
fi

mkdir -p "$LEDGER"
mkdir -p -m 700 "$KEYS"
chmod 700 "$KEYS"
if [ ! -f "$IDKEY" ]; then
  # ML-DSA-87 validator identity key (0600; only the short commitment is printed).
  "$MLDSA_CLI" identity-keygen --out "$IDKEY" > "$KEYS/mldsa-identity.txt"
  chmod 600 "$IDKEY"
fi
echo "ML-DSA $(grep -m1 '^identity key' "$KEYS/mldsa-identity.txt" 2>/dev/null || echo 'identity key: (see keys/mldsa-identity.txt)')"

ARGS=(--ledger "$LEDGER" --bind-address 127.0.0.1
      --rpc-port "$X1_LOCAL_RPC_PORT" --faucet-port "$X1_LOCAL_FAUCET_PORT"
      --gossip-port "$X1_LOCAL_GOSSIP_PORT" --dynamic-port-range "$X1_LOCAL_DYNAMIC_PORTS"
      --limit-ledger-size "$X1_LOCAL_LIMIT_LEDGER"
      --bpf-program "$V0" "$VERIFY_EXAMPLE_DIR/x1_mldsa_verify_example.so"
      --upgradeable-program "$V3" "$VERIFY_EXAMPLE_DIR/x1_mldsa_verify_example_v3.so" "$UPGRADE_AUTH"
      --mldsa-identity "$IDKEY")
# Every feature (X1 gates included) is active at genesis in
# solana-test-validator unless --deactivate-feature is given: none is.

RUNNER="$LEDGER/local-validator-run.sh"
{
  echo '#!/usr/bin/env bash'
  echo "# written by mldsa-tests/start-validator.sh at $(ts)"
  echo "echo \$\$ > $(printf %q "$PIDFILE")"
  echo "export RUST_LOG=$(printf %q "warn,solana_core::mldsa_identity_service=info,solana_turbine::broadcast_stage::standard_broadcast_run=info,solana_ledger::blockstore_processor=warn")"
  printf 'exec %q' "$X1_LOCAL_VALIDATOR_BIN"
  printf ' %q' "${ARGS[@]}"
  echo
} > "$RUNNER"
chmod 700 "$RUNNER"

# remain-on-exit: keep the pane after an exit so a start-up error stays
# readable (set in the same tmux command, before the runner can exit).
tmux new-session -d -s "$X1_LOCAL_TMUX" -x 200 -y 50 "$RUNNER" \; set-option -w remain-on-exit on >/dev/null

for _ in $(seq 1 180); do
  if curl -s -m 2 -X POST -H 'Content-Type: application/json' \
      -d '{"jsonrpc":"2.0","id":1,"method":"getHealth"}' "$LOCAL_URL" | grep -q '"ok"'; then
    echo "validator up: pid $(cat "$PIDFILE"), RPC $LOCAL_URL, ws ws://127.0.0.1:$((X1_LOCAL_RPC_PORT + 1)), tmux session $X1_LOCAL_TMUX, ledger $LEDGER"
    exit 0
  fi
  if [ -f "$PIDFILE" ] && ! kill -0 "$(cat "$PIDFILE")" 2>/dev/null; then
    echo "validator exited during start-up:"; tmux capture-pane -p -t "$X1_LOCAL_TMUX:" | tail -20
    exit 1
  fi
  sleep 1
done
echo "validator did not become healthy in 180 s (tmux attach -t $X1_LOCAL_TMUX)"
exit 1
