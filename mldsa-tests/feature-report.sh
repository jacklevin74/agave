#!/usr/bin/env bash
# Hand-run feature report against a running ML-DSA validator (by default the
# local one from mldsa-tests/start-validator.sh): real on-chain checks of
# every ported X1 feature, positive and negative, judged into one table
# (feature | PASS/FAIL/SKIP | detail). See mldsa-tests/FEATURE-REPORT.md.
#
# Usage: mldsa-tests/feature-report.sh [--rpc URL] [--ledger DIR] [--out-dir DIR]
#   --rpc URL     JSON-RPC URL (default http://127.0.0.1:$X1_LOCAL_RPC_PORT, 18899)
#   --ledger DIR  the validator's ledger (default as start-validator.sh). Needed
#                 for the identity / anchor / slot-signature checks (validator
#                 log, node identity and vote keypairs, ledger copy); those are
#                 SKIPped if the ledger does not belong to the RPC's validator.
#   --out-dir DIR where the report goes (default <repo>/../reports)
# Exit status: 0 only if no check FAILed (SKIPs allowed).
#
# Safe to re-run: every run uses fresh throwaway keys (scratch dir under the
# ledger, 0700, deleted at the end) funded by airdrop. The only lasting
# change to the validator is the identity anchor: the first run anchors the
# validator's own ML-DSA identity key (--mldsa-identity) in its vote account;
# later runs find it anchored. Anchor changes that could re-key the running
# validator (rotations, identity change, close) are only simulated.
set -uo pipefail
. "$(dirname "$0")/lib/common.sh"

: "${X1_LOCAL_LEDGER:=$(cd "$REPO/.." && pwd)/ledger-local}"
: "${X1_LOCAL_RPC_PORT:=18899}"
RPC_URL="http://127.0.0.1:$X1_LOCAL_RPC_PORT"
LEDGER=$X1_LOCAL_LEDGER
OUT_DIR="$(cd "$REPO/.." && pwd)/reports"
while [ $# -gt 0 ]; do
  case $1 in
    --rpc) RPC_URL=$2; shift 2 ;;
    --ledger) LEDGER=$2; shift 2 ;;
    --out-dir) OUT_DIR=$2; shift 2 ;;
    -h|--help) sed -n '2,23p' "$0"; exit 0 ;;
    *) echo "unknown argument $1"; exit 2 ;;
  esac
done
URL=$RPC_URL # rpc() in lib/common.sh
STAMP=$(date +%Y%m%d-%H%M%S)
mkdir -p "$OUT_DIR"
REPORT="$OUT_DIR/feature-report-$STAMP.md"

for b in "$E2E_ACCOUNTS" "$LOCALNET_TOOL" "$MLDSA_CLI" "$LEDGER_TOOL" "$VALIDATOR_BIN"; do
  [ -x "$b" ] || { echo "missing $b (run mldsa-tests/build.sh)"; exit 2; }
done
rpc getHealth | grep -q '"ok"' || { echo "RPC $URL is not healthy"; exit 2; }

# ---- scratch (throwaway keys; raw driver output) ----
SCRATCH_ROOT="$LEDGER/report-scratch"
[ -d "$LEDGER" ] || SCRATCH_ROOT="${TMPDIR:-/tmp}/x1-feature-report"
S="$SCRATCH_ROOT/$STAMP"
KEYS="$S/keys"
mkdir -p "$S" && mkdir -p -m 700 "$KEYS"
cleanup() { rm -rf "$KEYS" "$S/ledger-copy" "$S/side-ledger"; }
trap cleanup EXIT
# keep the raw output of the last 5 runs only
ls -1d "$SCRATCH_ROOT"/2* 2>/dev/null | sort | head -n -5 | xargs -r rm -rf
CHECKS="$S/checks.jsonl"; : > "$CHECKS"
log() { echo "[$(date -u +%T)] $*" | tee -a "$S/run.log"; }

check() { # group feature PASS|FAIL|SKIP detail
  python3 -c 'import json,sys; print(json.dumps({"group": sys.argv[1], "feature": sys.argv[2], "status": sys.argv[3], "detail": sys.argv[4]}))' \
    "$1" "$2" "$3" "$4" >> "$CHECKS"
  log "$3  $2 :: $(cut -c1-160 <<< "$4")"
}
pf() { [ "$1" = 1 ] && echo PASS || echo FAIL; }
jget() { python3 -c 'import sys,json
v=json.load(sys.stdin)
for k in sys.argv[1].split("."):
    v = v[int(k)] if isinstance(v, list) else (v or {}).get(k)
print(json.dumps(v) if isinstance(v,(dict,list,bool)) or v is None else v)' "$1"; }
slot() { rpc getSlot "[{\"commitment\":\"$1\"}]" | jget result; }

log "feature report $STAMP against $URL (ledger $LEDGER, scratch $S)"
rpc getVersion > "$S/version.json"
VERSION=$(jget result.solana-core < "$S/version.json")
IDENTITY=$(rpc getIdentity | jget result.identity)
GENESIS=$(rpc getGenesisHash | jget result)

# Is --ledger the ledger of the validator behind --rpc?
LOCAL=0
if [ -f "$LEDGER/validator-keypair.json" ] && \
   [ "$("$MLDSA_CLI" ed25519-keygen --show "$LEDGER/validator-keypair.json" 2>/dev/null)" = "$IDENTITY" ]; then
  LOCAL=1
fi
NOLOCAL="needs the validator's ledger (--ledger): $LEDGER does not hold the identity keypair of $IDENTITY"

# ---------------------------------------------------------------- gates
log "feature gates"
python3 - "$URL" > "$S/features.json" <<'PY'
import json, sys, urllib.request, base64
gates = [
  ("enable_tx_v1 (X1 v4.1 id, X1-gated)", "4uvXM3get2DpA9KpNCXuLWvE5GAu87YYdR12mwQMQYHv"),
  ("enable_x1_tx_v1_fees", "8oRe69f7enbEmxG4ZsKE2gSPTAK88sH7QryPARjSQQLZ"),
  ("enable_tx_v1_8k", "AXdmPqqvmpXcrnNkeXChQR25v27ntCdPqb8Cr8HuHSXf"),
  ("enable_tx_v1_12k", "H1pGZU7CKRx4aBFUB1a9WKUNXtZf8YHRQNFgeBhb5RGG"),
  ("enable_mldsa_precompile", "5TBRDATkPMEhjpmD3RLsbnCwkKtFmg5Z4rFzktoZNXSP"),
  ("enable_mldsa_verify_syscall", "AHanGrTupWzUi8wgUgbWUQiwuBViBcRedgMqCsCMUiE9"),
  ("enable_mldsa_fee_model", "DPuiwamJ446r1iJWQ9nwnhwVWtRYnHLyLv5kuz8NBec8"),
  ("enable_mldsa_accounts", "J8YeiSAMewRp3RNK6wZhct8TrXZZFaRdMTEDsjdSJBUh"),
  ("enable_mldsa_87", "GzxqSKRLMNGVr9CL3ZezfJBoskgeQrmoQLEMx4Na8yVB"),
  ("enable_mldsa_identity_binding", "D1MQRyXT4hVcR5JVRU5cuGQMrY4t9XQ1TNySEH8QJpdz"),
  ("enable_mldsa_identity_anchor", "HpAdT1iXhao5v6XRhDAbFbTcAETmNzw7Mx64552rFpZj"),
  ("enable_mldsa_slot_signatures", "36uSbzAU1zyGFgWkkUSeoKo1QcDsfLJfyDmgSZmCBm5u"),
  ("validate_fee_vote_transaction_instructions (X1 fee)", "4Kp81AABcBifmGpHrSPxRHDo6uDRMEdXxmkUiofzHofG"),
  ("enforce_minimum_transaction_fee (X1 fee)", "6GpyYbXUcGNXcGh9R9S7XQmh5ppPcz6zqiKJhPKySnj9"),
  ("require_vote_submission_for_fee_exemption (X1 fee)", "HhtwM53u6wMoeLM5gAFNjY9Epx16mx2YVPzDZeUzq2a3"),
  ("alpenglow (X1 v4.1 id)", "Akbg7s7jHkWBesstQvmYKgaErVo5115aL6etUxb33UJU"),
]
req = {"jsonrpc": "2.0", "id": 1, "method": "getMultipleAccounts",
       "params": [[g[1] for g in gates], {"encoding": "base64", "commitment": "finalized"}]}
r = json.load(urllib.request.urlopen(urllib.request.Request(
    sys.argv[1], json.dumps(req).encode(), {"Content-Type": "application/json"}), timeout=30))
out = []
for (name, gid), acc in zip(gates, r["result"]["value"]):
    st, at = "missing", None
    if acc:
        data = base64.b64decode(acc["data"][0])
        owner_ok = acc["owner"] == "Feature111111111111111111111111111111111111"
        if owner_ok and len(data) >= 9 and data[0] == 1:
            st, at = "active", int.from_bytes(data[1:9], "little")
        elif owner_ok:
            st = "pending"
        else:
            st = "wrong owner " + acc["owner"]
    out.append({"name": name, "id": gid, "status": st, "activated_at": at})
print(json.dumps(out))
PY
python3 - "$S/features.json" >> "$CHECKS" <<'PY'
import json, sys
for g in json.load(open(sys.argv[1])):
    ok = g["status"] == "active"
    print(json.dumps({"group": "gates", "feature": "gate " + g["name"],
                      "status": "PASS" if ok else "FAIL",
                      "detail": f'{g["id"]}: {g["status"]}' + (f' (activated at slot {g["activated_at"]})' if ok else "")}))
PY

# ---------------------------------------------------------------- consensus
log "consensus: processed / finalized advancing"
p1=$(slot processed); f1=$(slot finalized); sleep 6; p2=$(slot processed); f2=$(slot finalized)
check consensus "block production and finality (Alpenglow / Votor)" \
  "$(pf "$([ "$p2" -gt "$p1" ] && [ "$f2" -gt "$f1" ] && [ $((p2 - f2)) -lt 64 ] && echo 1 || echo 0)")" \
  "processed $p1 -> $p2, finalized $f1 -> $f2 in 6 s (lag $((p2 - f2))); version $VERSION"

# ---------------------------------------------------------------- native accounts
log "native ML-DSA accounts (mldsa_e2e_full --mode on, both levels; ~2 min)"
timeout 900 "$E2E_ACCOUNTS" --url "$URL" --mode on --keys-dir "$KEYS/accounts" \
  --out "$S/accounts.jsonl" > "$S/accounts.log" 2>&1
echo "$?" > "$S/accounts.exit"

# ---------------------------------------------------------------- localnet tool
ALL44=precompile,precompile-bad-sig,precompile-wrong-message,zero-sig,zero-cu,v1-cbix,legacy-precompile,v0-precompile,reserved-context,register,syscall-only,syscall-only-bad-sig,syscall-wrong-message,hybrid-syscall,hybrid-precompile-bad-mldsa,size-12288,size-12289
ALL87=precompile,precompile-bad-sig,precompile-wrong-message,reserved-context,register,syscall-only,syscall-only-bad-sig,syscall-wrong-message,hybrid-syscall,hybrid-precompile-32,size-12288,size-12289
tool() { # label program level scenarios
  timeout 600 "$LOCALNET_TOOL" --url "$URL" --label "$1" --program "$2" --level "$3" \
    --out "$S/tool.jsonl" --scenarios "$4" >> "$S/tool.log" 2>&1
  echo "$1 $?" >> "$S/tool.exit"
}
log "precompile / syscall / size scenarios (mldsa-localnet-tool)"
: > "$S/tool.exit"
tool v0-44 "$V0" 44 "$ALL44"
tool v0-87 "$V0" 87 "$ALL87"
tool v3-44 "$V3" 44 register,syscall-only,syscall-only-bad-sig
tool v3-87 "$V3" 87 register,syscall-only,syscall-only-bad-sig

# ---------------------------------------------------------------- RPC size caps
log "RPC encoded-size caps"
python3 - "$URL" > "$S/rpc-caps.json" <<'PY'
import json, sys, urllib.request
url = sys.argv[1]
def call(method, payload, enc):
    req = {"jsonrpc": "2.0", "id": 1, "method": method,
           "params": [payload, {"encoding": enc, "skipPreflight": True} if method == "sendTransaction"
                      else {"encoding": enc}]}
    r = json.load(urllib.request.urlopen(urllib.request.Request(
        url, json.dumps(req).encode(), {"Content-Type": "application/json"}), timeout=30))
    return r.get("error", {}).get("message") if "error" in r else "accepted: " + json.dumps(r.get("result"))[:120]
cases = [
  ("base64 v1 payload over the encoded cap", "gQ" + "A" * (16388 - 2), "base64",
   "base64 encoded data too large: 16388 bytes (max: encoded/raw 16384/12288)"),
  ("base64 legacy/v0 payload over the encoded cap", "AQ" + "A" * (1648 - 2), "base64",
   "base64 encoded data too large: 1648 bytes (max: encoded/raw 1644/1232)"),
  ("base58 payload over the encoded cap", "2" * 1700, "base58",
   "base58 encoded data too large: 1700 bytes (max: encoded/raw 1683/1232)"),
]
out = []
for name, payload, enc, want in cases:
    for method in ("sendTransaction", "simulateTransaction"):
        got = call(method, payload, enc)
        out.append({"case": name, "method": method, "want": want, "got": got, "ok": got is not None and want in got})
print(json.dumps(out))
PY

# ---------------------------------------------------------------- identity, anchor, slot signatures
if [ "$LOCAL" = 1 ]; then
  VLOG=$(readlink -f "$LEDGER/validator.log")
  IDKEY="$LEDGER/keys/mldsa-identity.json"
  IDSHORT=$(sed -n 's/^identity key: //p' "$LEDGER/keys/mldsa-identity.txt" 2>/dev/null | head -1)
  cmdline=$(tr '\0' ' ' < "/proc/$(cat "$LEDGER/local-validator.pid" 2>/dev/null)/cmdline" 2>/dev/null)
  log "validator identity key (log $VLOG)"
  loaded=$(grep -m1 "ML-DSA identity key $IDSHORT (ML-DSA-87) loaded" "$VLOG" | sed 's/.*\] //')
  gate=$(grep -m1 "enable_mldsa_identity_binding active" "$VLOG" | sed 's/.*\] //')
  published=$(grep -m1 "published ML-DSA identity binding $IDSHORT for" "$VLOG" | sed 's/.*\] //')
  verified=$(grep -m1 "verified ML-DSA identity binding: .* -> $IDSHORT" "$VLOG" | sed 's/.*\] //')
  refused=$(grep -c "ML-DSA identity binding of .* refused" "$VLOG")
  check identity "ML-DSA-87 validator identity key loaded (--mldsa-identity)" \
    "$(pf "$([ -n "$IDSHORT" ] && [ -n "$loaded" ] && grep -qF -- "--mldsa-identity $IDKEY" <<< "$cmdline" && echo 1 || echo 0)")" \
    "${loaded:-no 'loaded' line for ${IDSHORT:-?} in $VLOG}; node identity $IDENTITY"
  check identity "identity binding published in gossip and verified" \
    "$(pf "$([ -n "$published" ] && [ -n "$verified" ] && [ "$refused" = 0 ] && echo 1 || echo 0)")" \
    "${published:-not published}; ${verified:-not verified}; refused=$refused"

  # Negative: an Ed25519 keypair file as --mldsa-identity stops the validator
  # at start-up. A separate short-lived process (own ledger and ports, exits
  # before it opens either); the running validator is not touched.
  "$MLDSA_CLI" ed25519-keygen --out "$KEYS/side-ed25519.json" > /dev/null 2>&1
  mkdir -p "$S/side-ledger"
  timeout 90 "$VALIDATOR_BIN" --ledger "$S/side-ledger" --bind-address 127.0.0.1 --rpc-port 18999 \
    --faucet-port 18990 --gossip-port 18900 --dynamic-port-range 18901-18980 \
    --mldsa-identity "$KEYS/side-ed25519.json" > "$S/side-validator.out" 2>&1
  side_rc=$?
  side_err=$(grep -m1 "Error: ML-DSA identity key" "$S/side-validator.out" | cut -c1-200)
  check identity "Ed25519 keypair file as --mldsa-identity refused at start-up" \
    "$(pf "$([ "$side_rc" != 0 ] && [ "$side_rc" != 124 ] && [ -n "$side_err" ] && echo 1 || echo 0)")" \
    "separate solana-test-validator (scratch ledger, other ports): exit $side_rc; ${side_err:-no ML-DSA identity error}"

  # ---- identity anchor
  log "identity anchor"
  VOTE=$("$MLDSA_CLI" ed25519-keygen --show "$LEDGER/vote-account-keypair.json")
  IDKP="$LEDGER/validator-keypair.json"; VOTEWD="$LEDGER/vote-account-keypair.json"
  PAYER="$KEYS/payer.json"; EDOTHER="$KEYS/other-ed25519.json"
  "$MLDSA_CLI" ed25519-keygen --out "$PAYER" > /dev/null 2>&1
  "$MLDSA_CLI" ed25519-keygen --out "$EDOTHER" > /dev/null 2>&1
  for k in 2 3; do "$MLDSA_CLI" identity-keygen --out "$KEYS/id$k.json" > "$S/keygen-$k.txt" 2>&1; done
  K2="$KEYS/id2.json"; K3="$KEYS/id3.json"
  rpc requestAirdrop "[\"$("$MLDSA_CLI" ed25519-keygen --show "$PAYER")\", 10000000000]" > /dev/null
  for _ in $(seq 1 60); do
    [ "$(rpc getBalance "[\"$("$MLDSA_CLI" ed25519-keygen --show "$PAYER")\"]" | jget result.value)" -gt 0 ] 2>/dev/null && break; sleep 0.5
  done
  show() { "$MLDSA_CLI" identity-anchor-show --url "$URL" --vote-account "$VOTE" --json; }
  show > "$S/anchor-before.json"
  sim() { # json-file -> RPC simulateTransaction err of its base64 tx (null = would succeed)
    local b64; b64=$(python3 -c 'import sys,json; print(json.load(open(sys.argv[1]))["base64"])' "$1" 2>/dev/null)
    [ -z "$b64" ] && { echo "no-tx"; return; }
    rpc simulateTransaction "[\"$b64\",{\"encoding\":\"base64\",\"sigVerify\":true,\"commitment\":\"confirmed\"}]" \
      | python3 -c 'import sys,json; v=json.load(sys.stdin); print(json.dumps(v["result"]["value"]["err"]) if "result" in v else "rpc-error: " + v.get("error",{}).get("message","")[:120])'
  }
  cli() { # name subcommand args...: run mldsa-cli, json to $S/anchor-<name>.json, exit code echoed
    local name=$1; shift
    "$MLDSA_CLI" "$@" --url "$URL" --vote-account "$VOTE" --json > "$S/anchor-$name.json" 2> "$S/anchor-$name.err"
    echo $?
  }
  anchored=$(jget anchored < "$S/anchor-before.json")
  ID=(--identity "$IDKP" --withdrawer "$VOTEWD" --payer "$PAYER")
  if [ "$anchored" = false ]; then
    # First run: refuse a set without the withdrawer, then anchor the
    # validator's own key (the one it signs its slots with).
    r7=$(cli set-wrong-withdrawer identity-anchor --identity "$IDKP" --withdrawer "$EDOTHER" --payer "$PAYER" --key "$IDKEY")
    a7=$(show | jget anchored)
    ms=$(grep -qi "missing required signature" "$S/anchor-set-wrong-withdrawer.err" "$S/anchor-set-wrong-withdrawer.json" && echo 1 || echo 0)
    check anchor "anchor set without the vote account's withdrawer refused" \
      "$(pf "$([ "$r7" != 0 ] && [ "$ms" = 1 ] && [ "$a7" = false ] && echo 1 || echo 0)")" \
      "sent: exit $r7, missing required signature=$ms, anchored after=$a7"
    rs=$(cli set identity-anchor "${ID[@]}" --key "$IDKEY")
    show > "$S/anchor-after.json"
    check anchor "identity anchor set (node identity + withdrawer + ML-DSA-87 key, v1 12 KB tx)" \
      "$(pf "$([ "$rs" = 0 ] && [ "$(jget anchored < "$S/anchor-after.json")" = true ] && [ "$(jget current < "$S/anchor-after.json")" = true ] && echo 1 || echo 0)")" \
      "exit $rs; $(python3 -c 'import json,sys; v=json.load(open(sys.argv[1])); a=json.load(open(sys.argv[2])); print("slot=%s fee=%s size=%s; record: anchored_slot=%s level=%s sequence=%s" % (v.get("slot"), v.get("fee"), v.get("size"), a["anchored_slot"], a["level"], a["sequence"]))' "$S/anchor-set.json" "$S/anchor-after.json" 2>/dev/null)"
  else
    cp "$S/anchor-before.json" "$S/anchor-after.json"
    check anchor "identity anchor set (node identity + withdrawer + ML-DSA-87 key, v1 12 KB tx)" \
      "$(pf "$([ "$(jget current < "$S/anchor-after.json")" = true ] && echo 1 || echo 0)")" \
      "already anchored by an earlier run: $(python3 -c 'import json,sys; a=json.load(open(sys.argv[1])); print("anchored_slot=%s level=%s sequence=%s current=%s" % (a["anchored_slot"], a["level"], a["sequence"], a["current"]))' "$S/anchor-after.json")"
  fi
  ASLOT=$(jget anchored_slot < "$S/anchor-after.json"); ASEQ=$(jget sequence < "$S/anchor-after.json")
  # Every run: a change of the anchored record signed by the node identity and
  # the anchored key but not by the withdrawer (simulated).
  cli rot-nowd identity-anchor --identity "$IDKP" --withdrawer "$EDOTHER" --payer "$PAYER" --key "$IDKEY" --new-key "$K2" --dry-run > /dev/null
  nowd=$(sim "$S/anchor-rot-nowd.json")
  check anchor "anchor rotation without the vote account's withdrawer refused" \
    "$(pf "$([ "$nowd" != null ] && [ "$nowd" != no-tx ] && grep -q MissingRequiredSignature <<< "$nowd" && echo 1 || echo 0)")" \
    "rotation signed by the node identity and the anchored key, another key in the withdrawer's place, simulated (sigVerify): $nowd"
  # Changes of the anchored record are simulated only (sigVerify on, against
  # the live bank): a regression must not be able to re-key the running
  # validator.
  cli replay-set identity-anchor "${ID[@]}" --key "$IDKEY" --sequence 0 --dry-run > /dev/null
  cli rot-tampered identity-anchor "${ID[@]}" --key "$IDKEY" --new-key "$K2" --tamper --dry-run > /dev/null
  cli rot-wrongkey identity-anchor "${ID[@]}" --key "$K2" --new-key "$K3" --dry-run > /dev/null
  cli rot-wrongid identity-anchor --identity "$EDOTHER" --withdrawer "$VOTEWD" --payer "$PAYER" --key "$IDKEY" --new-key "$K2" --dry-run > /dev/null
  cli rot-otherlife identity-anchor "${ID[@]}" --key "$IDKEY" --new-key "$K2" --anchored-slot $((ASLOT + 1)) --dry-run > /dev/null
  cli rot-valid identity-anchor "${ID[@]}" --key "$IDKEY" --new-key "$K2" --dry-run > /dev/null
  neg="replayed set: $(sim "$S/anchor-replay-set.json"); tampered rotation by the anchored key: $(sim "$S/anchor-rot-tampered.json"); rotation signed by a non-anchored key: $(sim "$S/anchor-rot-wrongkey.json"); wrong node identity: $(sim "$S/anchor-rot-wrongid.json"); rotation for another anchored slot: $(sim "$S/anchor-rot-otherlife.json")"
  pos=$(sim "$S/anchor-rot-valid.json")
  nneg=$(grep -o 'null\|no-tx' <<< "$neg" | wc -l)
  check anchor "anchor negatives: replay, tampered, non-anchored key, wrong identity, other anchored slot" \
    "$(pf "$([ "$nneg" = 0 ] && [ "$pos" = null ] && echo 1 || echo 0)")" \
    "simulated (sigVerify) against the live bank, all must fail: $neg; control: valid rotation signed by the anchored key simulates $pos (not sent)"
  WD=(--withdrawer "$VOTEWD" --payer "$PAYER")
  cli chg-nokey identity-change "${WD[@]}" --new-identity "$EDOTHER" --dry-run > /dev/null
  cli chg-wrongkey identity-change "${WD[@]}" --new-identity "$EDOTHER" --key "$K2" --dry-run > /dev/null
  cli chg-tampered identity-change "${WD[@]}" --new-identity "$EDOTHER" --key "$IDKEY" --tamper --dry-run > /dev/null
  cli close-nokey vote-close "${WD[@]}" --recipient "$("$MLDSA_CLI" ed25519-keygen --show "$PAYER")" --dry-run > /dev/null
  cli chg-signed identity-change "${WD[@]}" --new-identity "$EDOTHER" --key "$IDKEY" --dry-run > /dev/null
  neg="identity change without the ML-DSA key: $(sim "$S/anchor-chg-nokey.json"); with a non-anchored key: $(sim "$S/anchor-chg-wrongkey.json"); tampered: $(sim "$S/anchor-chg-tampered.json"); close without the key: $(sim "$S/anchor-close-nokey.json")"
  pos=$(sim "$S/anchor-chg-signed.json")
  nneg=$(grep -o 'null\|no-tx' <<< "$neg" | wc -l)
  check anchor "anchored vote account: identity change / close need the anchored key" \
    "$(pf "$([ "$nneg" = 0 ] && [ "$pos" = null ] && echo 1 || echo 0)")" \
    "simulated (sigVerify), all must fail: $neg; control: identity change signed by the anchored key simulates $pos (not sent)"
  show > "$S/anchor-end.json"
  check anchor "anchor record unchanged by the negatives" \
    "$(pf "$([ "$(jget sequence < "$S/anchor-end.json")" = "$ASEQ" ] && [ "$(jget current < "$S/anchor-end.json")" = true ] && [ "$(jget anchored_slot < "$S/anchor-end.json")" = "$ASLOT" ] && echo 1 || echo 0)")" \
    "sequence $ASEQ -> $(jget sequence < "$S/anchor-end.json"), anchored_slot $ASLOT -> $(jget anchored_slot < "$S/anchor-end.json")"
  check anchor "anchor rotation K1 -> K2 and one-block key switch" SKIP \
    "not done live: rotating would re-key the running validator, which signs with its one --mldsa-identity key (simulated above as the positive control); covered by e2e anchor-on A3/A5"

  # ---- slot signatures
  log "slot signatures"
  first=$(grep -m1 "ML-DSA slot signature for slot" "$VLOG" | sed 's/.*\] //' | cut -c1-260)
  check slotsig "leader appends the ML-DSA slot signature FEC set (enable_mldsa_slot_signatures)" \
    "$(pf "$([ -n "$first" ] && grep -q "EntryBlockId root, key $IDSHORT" <<< "$first" && echo 1 || echo 0)")" \
    "${first:-no 'ML-DSA slot signature for slot' line in $VLOG}"
  # Replay the latest blocks on a copy of the ledger (read-only access to the
  # live blockstore, a few hundred ms), from the latest snapshot: with the
  # anchor in force every replayed block must carry a valid signature by the
  # anchored key (a missing or bad one makes the block dead and aborts).
  sleep 3
  END=$(slot finalized)
  SNAP=$(ls -1 "$LEDGER"/snapshot-*.tar.zst 2>/dev/null | sed 's/.*snapshot-\([0-9]*\)-.*/\1 &/' | sort -n | tail -1)
  if [ -z "$SNAP" ]; then
    check slotsig "replay of the latest blocks against the anchor (agave-ledger-tool)" SKIP "no snapshot archive in $LEDGER yet"
  else
    read -r SSLOT SFILE <<< "$SNAP"
    mkdir -p "$S/ledger-copy/snap"
    cp "$SFILE" "$S/ledger-copy/snap/"
    "$LEDGER_TOOL" --ledger "$LEDGER" --ignore-ulimit-nofile-error blockstore copy --starting-slot "$SSLOT" \
      --ending-slot "$END" --target-ledger "$S/ledger-copy/ledger" > "$S/ledger-copy.log" 2>&1
    crc=$?
    cp "$LEDGER/genesis.bin" "$LEDGER/genesis.tar.bz2" "$S/ledger-copy/ledger/" 2>/dev/null
    RUST_LOG=warn,solana_ledger::blockstore_processor=info timeout 600 "$LEDGER_TOOL" --ledger "$S/ledger-copy/ledger" \
      --ignore-ulimit-nofile-error verify --snapshots "$S/ledger-copy/snap" --abort-on-invalid-block > "$S/ledger-replay.log" 2>&1
    vrc=$?
    bad=$(grep -c "ML-DSA slot signature of leader" "$S/ledger-replay.log")
    read -r nb top <<< "$(python3 -c '
import re,sys
m = re.search(r"root slot is \d+, (\d+) banks?: ([0-9, ]+)", open(sys.argv[1]).read())
print(m.group(1), max(int(x) for x in m.group(2).replace(" ","").split(",") if x) if m else "0 0")' "$S/ledger-replay.log" 2>/dev/null || echo "0 0")"
    after=$(( top > ASLOT + 1 ? top - ASLOT - 1 : 0 ))
    check slotsig "replay of the latest blocks verifies their slot signatures against the anchor" \
      "$(pf "$([ "$crc" = 0 ] && [ "$vrc" = 0 ] && [ "$bad" = 0 ] && [ "${nb:-0}" -gt 1 ] && [ "$top" -gt $((ASLOT + 1)) ] && echo 1 || echo 0)")" \
      "agave-ledger-tool verify --abort-on-invalid-block on a copy of slots $SSLOT..$END (snapshot $SSLOT): exit $vrc, $nb banks up to slot $top ($([ "$SSLOT" -gt "$ASLOT" ] && echo "all" || echo "$after") after the anchor's block $ASLOT), invalid-slot-signature warnings $bad"
  fi
  check slotsig "block without / with a bad slot signature from an anchored leader rejected" SKIP \
    "needs a second leader or a forged block; a single-node validator never replays its own blocks. Covered by e2e anchor-nokey R1 (replay rejects exactly the block after the anchor) and local-cluster test_mldsa_slot_signatures_three_nodes"
else
  for f in "identity|ML-DSA-87 validator identity key loaded (--mldsa-identity)" \
           "identity|identity binding published in gossip and verified" \
           "identity|Ed25519 keypair file as --mldsa-identity refused at start-up" \
           "anchor|identity anchor set / negatives" \
           "slotsig|slot signature FEC set produced and verified on replay"; do
    check "${f%%|*}" "${f#*|}" SKIP "$NOLOCAL"
  done
fi

# ---------------------------------------------------------------- judge
log "judging"
python3 "$MLDSA_TESTS_DIR/py/feature_report.py" --dir "$S" --out "$REPORT" \
  --meta "$(python3 -c 'import json,sys; print(json.dumps(dict(zip(["stamp","url","version","identity","genesis","ledger","local"], sys.argv[1:]))))' \
           "$STAMP" "$URL" "$VERSION" "$IDENTITY" "$GENESIS" "$LEDGER" "$LOCAL")"
rc=$?
echo "report: $REPORT"
echo "raw output: $S"
exit "$rc"
