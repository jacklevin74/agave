#!/usr/bin/env bash
#
# Tests check-identity-funding.sh against mocked JSON-RPC responses (no
# network, no validator). Run: scripts/mldsa/test-check-identity-funding.sh

set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
script="$here/check-identity-funding.sh"
mock="$(mktemp -d)"
trap 'rm -rf "$mock"' EXIT

pass=0
fail=0
check() {
  local name="$1" expected_exit="$2" pattern="$3"
  shift 3
  local out code=0
  out="$(CHECK_IDENTITY_FUNDING_MOCK_DIR="$mock" "$script" "$@" 2>&1)" || code=$?
  if [[ "$code" == "$expected_exit" ]] && grep -qE -- "$pattern" <<<"$out"; then
    pass=$((pass + 1))
    echo "ok   $name"
  else
    fail=$((fail + 1))
    echo "FAIL $name (exit $code, expected $expected_exit, pattern '$pattern')"
    sed 's/^/     /' <<<"$out"
  fi
}

check_absent() {
  local name="$1" pattern="$2"
  shift 2
  local out
  out="$(CHECK_IDENTITY_FUNDING_MOCK_DIR="$mock" "$script" "$@" 2>&1)" || true
  if grep -qE -- "$pattern" <<<"$out"; then
    fail=$((fail + 1))
    echo "FAIL $name (unexpected '$pattern')"
    sed 's/^/     /' <<<"$out"
  else
    pass=$((pass + 1))
    echo "ok   $name"
  fi
}

rpc_result() { printf '{"jsonrpc":"2.0","id":1,"result":%s}\n' "$1"; }

rpc_result 890880 >"$mock/getMinimumBalanceForRentExemption.json"
# Five validators: A..D 20% each of the active stake, E delinquent with 20%,
# F unstaked (ignored). Identities: A funded, B below the default threshold,
# C missing (0 lamports), D exactly at the default threshold, E funded.
rpc_result '{"current":[
  {"votePubkey":"VoteA","nodePubkey":"NodeA","activatedStake":100},
  {"votePubkey":"VoteB","nodePubkey":"NodeB","activatedStake":100},
  {"votePubkey":"VoteC","nodePubkey":"NodeC","activatedStake":100},
  {"votePubkey":"VoteD","nodePubkey":"NodeD","activatedStake":100},
  {"votePubkey":"VoteF","nodePubkey":"NodeF","activatedStake":0}],
 "delinquent":[
  {"votePubkey":"VoteE","nodePubkey":"NodeE","activatedStake":100}]}' \
  >"$mock/getVoteAccounts.json"
# getMultipleAccounts is called with the unique node keys, sorted:
# NodeA NodeB NodeC NodeD NodeE.
rpc_result '{"context":{"slot":1},"value":[
  {"lamports":1000000000},{"lamports":21000},null,{"lamports":10890880},
  {"lamports":5000000000}]}' >"$mock/getMultipleAccounts.json"

check "default threshold lists B and C" 1 \
  "Below threshold: 2 vote account\(s\), 40% of active stake \(1 with no identity account" --url mock
check "lists the under-funded identity" 1 "VoteB +NodeB +21000 +20" --url mock
check "lists the missing identity" 1 "VoteC +NodeC +0 +20" --url mock
check "unstaked vote account is ignored" 1 "^Staked vote accounts: 5$" --url mock
check_absent "account at the threshold is not listed" "NodeD" --url mock
check_absent "funded accounts are not listed" "NodeA|NodeE" --url mock
check "low absolute threshold: only the missing identity" 1 \
  "Below threshold: 1 vote account\(s\), 20% of active stake" --url mock --min-lamports 1
check "zero margin keeps the rent-exempt minimum" 1 \
  "Threshold: 890880 lamports" --url mock --margin-lamports 0
check "high threshold lists all five" 1 \
  "Below threshold: 5 vote account\(s\), 100% of active stake" --url mock --min-lamports 10000000000

# Everyone funded: exit 0.
rpc_result '{"context":{"slot":1},"value":[
  {"lamports":1000000000},{"lamports":1000000000},{"lamports":1000000000},
  {"lamports":1000000000},{"lamports":1000000000}]}' >"$mock/getMultipleAccounts.json"
check "all funded" 0 "No staked identity is below the threshold" --url mock

# More than 100 identities: balances are fetched in chunks of 100.
{
  printf '{"jsonrpc":"2.0","id":1,"result":{"current":['
  for i in $(seq -w 0 149); do
    [[ "$i" == 000 ]] || printf ','
    printf '{"votePubkey":"Vote%s","nodePubkey":"Node%s","activatedStake":1}' "$i" "$i"
  done
  printf '],"delinquent":[]}}\n'
} >"$mock/getVoteAccounts.json"
rm "$mock/getMultipleAccounts.json"
chunk() { # first last funded_from: lamports 0 below funded_from, else 1 SOL
  printf '{"jsonrpc":"2.0","id":1,"result":{"context":{"slot":1},"value":['
  for ((i = $1; i <= $2; i++)); do
    [[ "$i" == "$1" ]] || printf ','
    if ((i < $3)); then printf 'null'; else printf '{"lamports":1000000000}'; fi
  done
  printf ']}}\n'
}
chunk 0 99 0 >"$mock/getMultipleAccounts.0.json"
chunk 100 149 120 >"$mock/getMultipleAccounts.1.json"
check "150 identities in two chunks, 20 missing" 1 \
  "Below threshold: 20 vote account\(s\), 13.333% of active stake \(20 with no identity" --url mock

# RPC error and usage errors: exit 2.
echo '{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"boom"}}' \
  >"$mock/getMinimumBalanceForRentExemption.json"
check "RPC error" 2 "returned an error" --url mock
check "bad amount" 2 "non-negative integers" --url mock --min-lamports -5

echo "passed: $pass, failed: $fail"
[[ "$fail" -eq 0 ]]
