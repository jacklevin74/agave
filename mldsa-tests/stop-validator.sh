#!/usr/bin/env bash
# Stop the local validator started by mldsa-tests/start-validator.sh: only the
# process recorded in its pid file, and only if that process is a validator
# on the same ledger. Idempotent (exit 0 if nothing is running). Removes the
# tmux session it started. The ledger is kept.
# Env: X1_LOCAL_LEDGER, X1_LOCAL_TMUX (as in start-validator.sh).
set -uo pipefail
. "$(dirname "$0")/lib/common.sh"

: "${X1_LOCAL_LEDGER:=$(cd "$REPO/.." && pwd)/ledger-local}"
: "${X1_LOCAL_TMUX:=agave-validator}"
LEDGER=$X1_LOCAL_LEDGER
PIDFILE="$LEDGER/local-validator.pid"

ours() { # pid -> 0 if it is a validator on our ledger
  kill -0 "$1" 2>/dev/null && tr '\0' ' ' < "/proc/$1/cmdline" 2>/dev/null | grep -qF -- "--ledger $LEDGER "
}

stopped=0
if [ -f "$PIDFILE" ]; then
  pid=$(cat "$PIDFILE")
  if ours "$pid"; then
    echo "stopping validator pid $pid"
    kill "$pid"
    for _ in $(seq 1 60); do ours "$pid" || break; sleep 1; done
    if ours "$pid"; then echo "still running after 60 s: SIGKILL"; kill -9 "$pid"; sleep 1; fi
    stopped=1
  else
    echo "pid file $PIDFILE is stale (pid $pid is not a validator on $LEDGER); not killing anything"
  fi
  rm -f "$PIDFILE"
else
  echo "no pid file ($PIDFILE): nothing to stop"
fi
# The session only ever runs the validator's runner script (remain-on-exit);
# remove it so the next start is not refused.
if tmux has-session -t "=$X1_LOCAL_TMUX" 2>/dev/null; then
  cmd=$(tmux list-panes -t "=$X1_LOCAL_TMUX" -F '#{pane_start_command}' 2>/dev/null | head -1)
  if grep -qF "$LEDGER/local-validator-run.sh" <<< "$cmd"; then
    tmux kill-session -t "=$X1_LOCAL_TMUX"
    echo "tmux session $X1_LOCAL_TMUX removed"
  else
    echo "tmux session $X1_LOCAL_TMUX was not started by start-validator.sh; left alone"
  fi
fi
[ "$stopped" = 1 ] && echo "stopped" || true
exit 0
