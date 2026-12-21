#!/usr/bin/env bash
#
# Lists every staked vote account whose node identity (the vote fee payer)
# holds less than a minimum balance, with its share of the active stake, and
# prints the total stake share below the minimum.
#
# Under the Alpenglow vote fee rule (docs/mldsa/rollout.md) votes are free
# until the Alpenglow genesis certificate and are BLS messages after it, so
# this is an operating-balance check, not a liveness precondition. The one
# hard requirement is that the identity exists: an identity with 0 lamports
# cannot vote at all (InvalidAccountForFee).
#
# Usage:
#   check-identity-funding.sh --url <RPC_URL> [--min-lamports N | --margin-lamports N]
#
#   --url URL            JSON-RPC endpoint (default: $RPC_URL or http://127.0.0.1:8899)
#   --min-lamports N     absolute threshold in lamports (overrides the default)
#   --margin-lamports N  default threshold = rent-exempt minimum of a 0-byte
#                        system account + N (default N: 10,000,000 = 0.01 SOL)
#   --commitment C       RPC commitment (default: confirmed)
#
# Exit codes: 0 none below the threshold; 1 some below (listed); 2 usage or
# RPC error.
#
# Needs curl and jq. For tests, CHECK_IDENTITY_FUNDING_MOCK_DIR=<dir> reads
# each RPC response from <dir>/<method>.json instead of calling the RPC
# (getMultipleAccounts may be split as getMultipleAccounts.<n>.json, n = 0..).

set -euo pipefail

usage() {
  sed -n '2,/^set -euo/p' "$0" | sed -e '/^set -euo/d' -e 's/^# \{0,1\}//'
  exit 2
}

url="${RPC_URL:-http://127.0.0.1:8899}"
min_lamports=""
margin_lamports=10000000
commitment=confirmed

while [[ $# -gt 0 ]]; do
  case "$1" in
    --url | -u) url="${2:?}"; shift 2 ;;
    --min-lamports) min_lamports="${2:?}"; shift 2 ;;
    --margin-lamports) margin_lamports="${2:?}"; shift 2 ;;
    --commitment) commitment="${2:?}"; shift 2 ;;
    -h | --help) usage ;;
    *) echo "unknown argument: $1" >&2; usage ;;
  esac
done

for n in "$min_lamports" "$margin_lamports"; do
  if [[ -n "$n" && ! "$n" =~ ^[0-9]+$ ]]; then
    echo "lamport amounts must be non-negative integers: $n" >&2
    exit 2
  fi
done

for tool in curl jq; do
  command -v "$tool" >/dev/null || { echo "$tool is required" >&2; exit 2; }
done

multiple_accounts_call=0

# rpc METHOD PARAMS_JSON -> prints the "result" member, exits 2 on error.
rpc() {
  local method="$1" params="$2" response
  if [[ -n "${CHECK_IDENTITY_FUNDING_MOCK_DIR:-}" ]]; then
    local file="$CHECK_IDENTITY_FUNDING_MOCK_DIR/$method.json"
    if [[ "$method" == getMultipleAccounts \
      && -f "$CHECK_IDENTITY_FUNDING_MOCK_DIR/$method.$multiple_accounts_call.json" ]]; then
      file="$CHECK_IDENTITY_FUNDING_MOCK_DIR/$method.$multiple_accounts_call.json"
    fi
    response="$(cat "$file")" || { echo "mock response missing: $file" >&2; exit 2; }
  else
    response="$(curl -sS --fail --max-time 30 "$url" -H 'content-type: application/json' \
      -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$method\",\"params\":$params}")" \
      || { echo "RPC request $method to $url failed" >&2; exit 2; }
  fi
  if ! jq -e 'has("result")' >/dev/null <<<"$response"; then
    echo "RPC $method returned an error: $(jq -c '.error // .' <<<"$response")" >&2
    exit 2
  fi
  jq -c '.result' <<<"$response"
}

rent_exempt_minimum="$(rpc getMinimumBalanceForRentExemption '[0]')"
if [[ -z "$min_lamports" ]]; then
  min_lamports=$((rent_exempt_minimum + margin_lamports))
fi

vote_accounts="$(rpc getVoteAccounts "[{\"commitment\":\"$commitment\"}]")"
# One row per staked vote account: [votePubkey, nodePubkey, activatedStake].
staked="$(jq -c '[(.current + .delinquent)[] | select(.activatedStake > 0)
  | {vote: .votePubkey, node: .nodePubkey, stake: .activatedStake}]' <<<"$vote_accounts")"
num_staked="$(jq 'length' <<<"$staked")"
if [[ "$num_staked" -eq 0 ]]; then
  echo "no staked vote accounts found at $url" >&2
  exit 2
fi

# Identity balances, 100 accounts per getMultipleAccounts call.
balances='{}'
mapfile -t nodes < <(jq -r '[.[].node] | unique | .[]' <<<"$staked")
for ((i = 0; i < ${#nodes[@]}; i += 100)); do
  chunk="$(printf '%s\n' "${nodes[@]:i:100}" | jq -R . | jq -sc .)"
  result="$(rpc getMultipleAccounts \
    "[$chunk,{\"commitment\":\"$commitment\",\"encoding\":\"base64\",\"dataSlice\":{\"offset\":0,\"length\":0}}]")"
  multiple_accounts_call=$((multiple_accounts_call + 1))
  balances="$(jq -c --argjson keys "$chunk" --argjson acc "$balances" '
    [.value as $v | range(0; $keys | length) | {($keys[.]): ($v[.].lamports // 0)}]
    | add + $acc' <<<"$result")"
done

report="$(jq -c --argjson balances "$balances" --argjson min "$min_lamports" '
  (map(.stake) | add) as $total
  | map(. + {balance: $balances[.node], share: (.stake / $total * 100)})
  | {total: $total,
     below: map(select(.balance < $min)) | sort_by(-.stake)}' <<<"$staked")"

num_below="$(jq '.below | length' <<<"$report")"
echo "RPC: $url"
echo "Threshold: $min_lamports lamports (rent-exempt minimum $rent_exempt_minimum)"
echo "Staked vote accounts: $num_staked"
if [[ "$num_below" -eq 0 ]]; then
  echo "No staked identity is below the threshold."
  exit 0
fi

printf '\n%-44s  %-44s  %20s  %9s\n' "VOTE ACCOUNT" "NODE IDENTITY" "BALANCE (lamports)" "STAKE %"
jq -r '.below[] | [.vote, .node, .balance, (.share * 1000 | round / 1000)] | @tsv' <<<"$report" |
  while IFS=$'\t' read -r vote node balance share; do
    printf '%-44s  %-44s  %20s  %9s\n' "$vote" "$node" "$balance" "$share"
  done
echo
jq -r '"Below threshold: \(.below | length) vote account(s), "
  + "\((.below | map(.stake) | add) / .total * 100 * 1000 | round / 1000)% of active stake"
  + " (\(.below | map(select(.balance == 0)) | length) with no identity account: cannot vote)"' <<<"$report"
exit 1
