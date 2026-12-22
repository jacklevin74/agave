#!/usr/bin/env python3
"""Judge the raw output of mldsa-tests/feature-report.sh into one table
(feature | PASS/FAIL/SKIP | detail), print it, save it as Markdown and exit
0 only if no row FAILed.

Inputs (all in --dir): checks.jsonl (rows decided by the shell script),
accounts.jsonl (+ accounts.exit) from mldsa_e2e_full --mode on, tool.jsonl
(+ tool.exit) from mldsa-localnet-tool, rpc-caps.json.
"""

import argparse
import json
import os
import sys

GROUPS = [
    ("gates", "Feature gates (on-chain feature accounts)"),
    ("consensus", "Consensus"),
    ("native", "Native ML-DSA accounts (v1 transactions signed by ML-DSA keys)"),
    ("precompile", "ML-DSA precompile"),
    ("syscall", "sol_mldsa_verify syscall (verify-example programs)"),
    ("size", "8 KB v1 transactions (enable_tx_v1_8k)"),
    ("fees", "Fees (X1 v1 fee model)"),
    ("rpc", "RPC"),
    ("versions", "Transaction versions"),
    ("identity", "Validator ML-DSA identity"),
    ("anchor", "On-chain identity anchor"),
    ("slotsig", "Slot / block signatures"),
]

PRICE = {44: 14_400, 87: 38_400}  # verify CU per ML-DSA signature
LAMPORTS_PER_CU = 10
MIN_FEE = 1_500
CONFIG_BYTES = 8  # the tool's v1 TransactionConfig: CU limit + loaded-data limit


def surcharge(size):
    # Every billable v1 byte costs 10 lamports (no free prefix below 4,096).
    return LAMPORTS_PER_CU * max(0, size - CONFIG_BYTES)


def load_jsonl(path):
    if not os.path.exists(path):
        return []
    rows = []
    for line in open(path):
        line = line.strip()
        if line:
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    return rows


class Report:
    def __init__(self):
        self.rows = []

    def add(self, group, feature, status, detail):
        self.rows.append({"group": group, "feature": feature, "status": status, "detail": detail})

    def judge(self, group, feature, ok, detail, missing=False):
        """ok: bool; missing: the inputs were not there at all (FAIL too: the
        check was supposed to run)."""
        if missing:
            self.add(group, feature, "FAIL", "no result: " + detail)
        else:
            self.add(group, feature, "PASS" if ok else "FAIL", detail)


def short(s, n=140):
    s = str(s)
    return s if len(s) <= n else s[: n - 1] + "…"


def native(rep, d):
    rows = [r for r in load_jsonl(os.path.join(d, "accounts.jsonl")) if not r.get("summary")]
    summary = next((r for r in load_jsonl(os.path.join(d, "accounts.jsonl")) if r.get("summary")), None)
    exit_code = open(os.path.join(d, "accounts.exit")).read().strip() if os.path.exists(os.path.join(d, "accounts.exit")) else "?"
    by = {r["id"]: r for r in rows}
    used = set()

    def group(feature, ids, describe):
        present = [by[i] for i in ids if i in by]
        used.update(i for i in ids if i in by)
        if not present:
            rep.judge("native", feature, False, "driver rows " + ", ".join(ids) + " missing", missing=True)
            return
        failed = [r["id"] for r in present if not r["pass"]]
        missing = [i for i in ids if i not in by]
        ok = not failed and not missing
        detail = describe(present)
        if failed:
            detail = "FAILED rows " + ", ".join(failed) + "; " + detail
        if missing:
            detail = "missing rows " + ", ".join(missing) + "; " + detail
        rep.judge("native", feature, ok, detail)

    def tx(r):
        x = r["details"]
        return (f'{r["id"]}: {x.get("size")} B v{x.get("version")}, slot {x.get("slot")}, fee {x.get("fee")}, '
                f'sender -{x.get("amount", 0) + (x.get("fee") or 0)}, receiver +{x.get("amount")}')

    for lvl in (44, 87):
        p = f"{lvl}-"
        group(f"native ML-DSA-{lvl} accounts created (derived address, funded by v1 and legacy transfers)",
              [p + "A0", p + "A1", p + "A2"] + [p + f"F{i}" for i in range(1, 7)] + [p + f"A{i}" for i in range(3, 9)],
              lambda rs: f"{len(rs)} steps; e.g. " + tx(next(r for r in rs if r["id"].endswith("F1"))))
        group(f"ML-DSA-{lvl}-signed v1 transfer sent, confirmed, balances reconciled",
              [p + "T2", p + "T3", p + "T4"],
              lambda rs: "; ".join(tx(r) for r in rs[1:2]) + f' (sig {short(rs[1]["details"].get("sig"), 24)}); {len(rs)} transfers, '
                         "each: sender -(amount+fee), receiver +amount, fee payer = the ML-DSA account")
        group(f"ML-DSA-{lvl}: 12 sequential transfers reconciled against the ledger",
              [p + f"S{i:02d}" for i in range(1, 13)] + [p + "S99"],
              lambda rs: short(json.dumps(rs[-1]["details"]), 200))
        group(f"ML-DSA-{lvl} negatives: wrong signer, wrong level, tampered message / signature, unsigned, "
              "insufficient funds, rent floor, replay, re-sign",
              [p + i for i in ("N1a", "N1b", "N1c", "N2", "N2b", "N3", "N4", "N5", "N6", "N8")],
              lambda rs: f"{sum(r['pass'] for r in rs)}/{len(rs)} refused as expected, no balance change; "
                         + short("N6 replay: " + str(by.get(p + "N6", {}).get("details", {}).get("replay_error")), 120))
        group(f"ML-DSA-{lvl}: unsigned preview (simulate, sigVerify off) and hybrid ML-DSA fee payer + Ed25519 co-signer",
              [p + "T5", p + "T6"], lambda rs: "; ".join(short(f'{r["id"]}: ' + json.dumps(r["details"]), 110) for r in rs))
    group("cross-level transfers (-44 <-> -87) and key substitution refused", ["X1", "X2", "X3", "X4"],
          lambda rs: "; ".join(tx(r) if r["id"] != "X4" else "X4 (valid -87 signature for a -44 account) refused" for r in rs))
    group("control: Ed25519 v1 replay refused; final balances", ["A", "N7", "Z1"],
          lambda rs: short(json.dumps(by.get("N7", {}).get("details")), 160))
    other = [r for r in rows if r["id"] not in used]
    if other:
        bad = [r["id"] for r in other if not r["pass"]]
        rep.judge("native", "other native-account driver rows", not bad,
                  f"{len(other)} rows" + (", FAILED " + ", ".join(bad) if bad else " all pass"))
    rep.judge("native", "native-account driver completed",
              exit_code == "0" and summary is not None and summary.get("fail") == 0,
              f"mldsa_e2e_full --mode on: exit {exit_code}, " + (f'{summary["pass"]} pass / {summary["fail"]} fail' if summary else "no summary"))
    return rows


def tool(rep, d):
    rows = [r for r in load_jsonl(os.path.join(d, "tool.jsonl")) if not r.get("summary")]
    by = {(r["validator"], r["scenario"]): r for r in rows}
    exits = open(os.path.join(d, "tool.exit")).read().split() if os.path.exists(os.path.join(d, "tool.exit")) else []

    def get(keys):
        return [by[k] for k in keys if k in by], [k for k in keys if k not in by]

    def landed(r):
        if r.get("ok") is True:
            return f'{r["scenario"]} ({r["validator"]}): landed ok, {r["size"]} B, slot {r.get("slot")}, fee {r.get("fee")}'
        if r.get("ok") is False:
            return f'{r["scenario"]} ({r["validator"]}): landed failed {json.dumps(r.get("err"))}, fee {r.get("fee")}'
        return f'{r["scenario"]} ({r["validator"]}): refused ({short(r.get("send_error") or r.get("simulate"), 90)})'

    def group(g, feature, keys, extra=None):
        present, missing = get(keys)
        if not present:
            rep.judge(g, feature, False, "tool rows missing: " + ", ".join("/".join(k) for k in keys), missing=True)
            return
        failed = [r for r in present if not r["pass"]]
        ok = not failed and not missing
        if extra is not None:
            ok2, why = extra(present)
            ok = ok and ok2
        else:
            why = ""
        detail = "; ".join(landed(r) for r in present)
        if why:
            detail += "; " + why
        if failed:
            detail = "UNEXPECTED: " + ", ".join(r["scenario"] for r in failed) + "; " + detail
        if missing:
            detail = "missing " + ", ".join("/".join(k) for k in missing) + "; " + detail
        rep.judge(g, feature, ok, detail)

    # precompile
    group("precompile", "ML-DSA-44 precompile: valid signature verifies (v1)", [("v0-44", "precompile")])
    group("precompile", "ML-DSA-87 precompile: valid signature verifies (v1); hybrid Ed25519 + ML-DSA-87",
          [("v0-87", "precompile"), ("v0-87", "hybrid-precompile-32")])
    for lvl, extra in ((44, ["zero-sig", "hybrid-precompile-bad-mldsa"]), (87, [])):
        keys = [(f"v0-{lvl}", s) for s in ["precompile-bad-sig", "precompile-wrong-message", "reserved-context"] + extra]
        group("precompile", f"ML-DSA-{lvl} precompile negatives: bad signature, wrong message, reserved context"
              + (", 0 signatures, hybrid with a bad ML-DSA signature" if extra else "")
              + " (fail, fee still charged)", keys,
              lambda rs: (all(r.get("ok") is False and (r.get("fee") or 0) > 0 for r in rs),
                          "all landed as failed transactions with a fee"))
    # syscall
    for lvl in (44, 87):
        group("syscall", f"sol_mldsa_verify ML-DSA-{lvl}: register key, verify good signature (SBPF v0 and v3), hybrid",
              [(f"v0-{lvl}", "register"), (f"v0-{lvl}", "syscall-only"), (f"v0-{lvl}", "hybrid-syscall"),
               (f"v3-{lvl}", "register"), (f"v3-{lvl}", "syscall-only")])
        group("syscall", f"sol_mldsa_verify ML-DSA-{lvl}: tampered signature / wrong message rejected",
              [(f"v0-{lvl}", "syscall-only-bad-sig"), (f"v0-{lvl}", "syscall-wrong-message"),
               (f"v3-{lvl}", "syscall-only-bad-sig")],
              lambda rs: (all(r.get("ok") is False and "Custom" in json.dumps(r.get("err")) for r in rs),
                          "program error " + ", ".join(sorted({json.dumps(r.get("err")) for r in rs}))))
    # size
    group("size", "v1 tx of exactly 8,192 bytes accepted (ML-DSA-44 and -87 precompile)",
          [("v0-44", "size-8192"), ("v0-87", "size-8192")],
          lambda rs: (all(r.get("size") == 8192 and r.get("stored_size") == 8192 for r in rs), "stored size 8,192 B"))
    need = "decoded data too large: 8193 bytes (max: 8192 bytes)"
    group("size", "v1 tx of 8,193 bytes refused", [("v0-44", "size-8193"), ("v0-87", "size-8193")],
          lambda rs: (all(r.get("size") == 8193 and r.get("ok") is None and need in (r.get("send_error") or "") for r in rs),
                      f'RPC error "{need}" (skipPreflight), never lands'))
    # versions
    group("versions", "legacy / v0 transaction with an ML-DSA precompile instruction refused",
          [("v0-44", "legacy-precompile"), ("v0-44", "v0-precompile")],
          lambda rs: (all("UnsupportedVersion" in str((r.get("simulate") or {}).get("err")) and r.get("ok") is not True for r in rs),
                      "simulate: UnsupportedVersion; sent with skipPreflight: never landed, no fee"))

    # fees: every landed tool tx: fee == getFeeForMessage == simulate fee;
    # and the X1 v1 formula where the composition is known.
    def formula(r):
        lvl, sc, size = r["level"], r["scenario"], r["size"]
        if sc in ("precompile", "precompile-bad-sig", "precompile-wrong-message", "reserved-context", "size-8192"):
            return max(MIN_FEE, LAMPORTS_PER_CU * PRICE[lvl]) + surcharge(size)
        if sc == "zero-sig":  # 0 declared signatures are charged as 1
            return max(MIN_FEE, LAMPORTS_PER_CU * PRICE[lvl]) + surcharge(size)
        if sc == "v1-cbix":  # SetComputeUnitLimit(0) ignored; the compute-budget builtin's 150 CU
            return max(MIN_FEE, LAMPORTS_PER_CU * (PRICE[lvl] + 150)) + surcharge(size)
        if sc in ("syscall-only", "syscall-only-bad-sig", "syscall-wrong-message"):
            cu = 100_000 if lvl == 87 else 40_000  # the configured v1 CU limit
            return max(MIN_FEE, LAMPORTS_PER_CU * cu) + surcharge(size)
        if sc == "register":  # configured limit + system program builtin (150 CU)
            cu = 100_000 if lvl == 87 else 20_000
            return max(MIN_FEE, LAMPORTS_PER_CU * (cu + 150)) + surcharge(size)
        if sc == "zero-cu":
            # v1 tx: 0 CU is priced at the 1,500 floor, plus the per-byte fee.
            return MIN_FEE + surcharge(size)
        return None

    landed_rows = [r for r in rows if r.get("fee") is not None]
    if landed_rows:
        mism, fmis, nform = [], [], 0
        for r in landed_rows:
            sim = (r.get("simulate") or {}).get("fee")
            if not (r["fee"] == r.get("fee_for_message") == sim):
                mism.append(f'{r["validator"]}/{r["scenario"]}: fee {r["fee"]} getFeeForMessage {r.get("fee_for_message")} simulate {sim}')
            f = formula(r)
            if f is not None:
                nform += 1
                if f != r["fee"]:
                    fmis.append(f'{r["validator"]}/{r["scenario"]}: fee {r["fee"]} expected {f}')
        ex = {r["scenario"] + "-" + str(r["level"]): r["fee"] for r in landed_rows
              if r["scenario"] in ("precompile", "syscall-only", "size-8192")}
        rep.judge("fees", "precompile / syscall / 8 KB tx fee = getFeeForMessage = simulate fee = X1 v1 formula",
                  not mism and not fmis,
                  f"{len(landed_rows)} landed txs, fee == getFeeForMessage == simulate for all"
                  + (" EXCEPT " + "; ".join(mism) if mism else "")
                  + f"; {nform} checked against 10 lamports x (ML-DSA price 14,400 / 38,400 CU per signature or the v1 CU limit, + builtins) "
                    "+ 10 lamports per billable v1 byte (min 1,500)" + (": MISMATCH " + "; ".join(fmis) if fmis else ": all match")
                  + "; e.g. " + ", ".join(f"{k} {v}" for k, v in sorted(ex.items())))
    else:
        rep.judge("fees", "precompile / syscall / 8 KB tx fee = getFeeForMessage = simulate fee = X1 v1 formula", False,
                  "no landed tool transactions", missing=True)
    cb = by.get(("v0-44", "v1-cbix"))
    pc = by.get(("v0-44", "precompile"))
    zc = by.get(("v0-44", "zero-cu"))
    if cb and pc and zc:
        ok = (cb.get("ok") is True and cb.get("fee") == LAMPORTS_PER_CU * (PRICE[44] + 150) + surcharge(cb["size"])
              and zc.get("ok") is False and zc.get("fee") == MIN_FEE + surcharge(zc["size"]))
        rep.judge("fees", "v1 fee rules: compute-budget instruction in a v1 message ignored; zero CU limit pays the 1,500 minimum plus the per-byte fee",
                  ok, f'precompile + SetComputeUnitLimit(0): fee {cb.get("fee")} (precompile alone {pc.get("fee")}, +150 CU builtin; '
                      f'the 0 limit is not applied: tx ok={cb.get("ok")}); BPF ix with v1 CU limit 0: failed {json.dumps(zc.get("err"))}, fee {zc.get("fee")} (expected {MIN_FEE} + {surcharge(zc["size"])})')
    else:
        rep.judge("fees", "v1 fee rules: compute-budget instruction ignored; zero CU limit pays the minimum plus the per-byte fee", False,
                  "tool rows v1-cbix / precompile / zero-cu missing", missing=True)
    # rpc: v1 round trip
    lr = [r for r in rows if r.get("ok") is not None]
    if lr:
        bad = [f'{r["validator"]}/{r["scenario"]}' for r in lr if not (r.get("stored_matches_sent") and r.get("json_encoding_ok"))]
        rep.judge("rpc", "getTransaction of v1 ML-DSA transactions (base64 bytes == sent, json encoding)", not bad,
                  f"{len(lr)} landed v1 txs read back (up to {max(r['size'] for r in lr)} B)" + (": MISMATCH " + ", ".join(bad) if bad else ": all identical"))
    rep.judge("rpc", "base64 v1 transaction of 8,192 bytes accepted by sendTransaction / simulateTransaction",
              all(by.get((f"v0-{l}", "size-8192"), {}).get("ok") is True for l in (44, 87)),
              "see the 8 KB rows (RpcClient sends base64)")
    bad_exit = [e for e in zip(exits[0::2], exits[1::2]) if e[1] != "0"]
    rep.judge("precompile", "localnet tool runs completed", len(exits) >= 8 and not bad_exit,
              f"{len(exits) // 2} tool runs, {len(rows)} transactions" + (", non-zero exit: " + str(bad_exit) if bad_exit else ", all exit 0"))
    return rows


def accounts_fees(rep, rows):
    tr = [r for r in rows if r.get("details", {}).get("fee_checks") is not None]
    if not tr:
        rep.judge("fees", "native transfer fee = getFeeForMessage = simulate = X1 formula", False, "no transfer rows", missing=True)
        return
    ml = [r for r in tr if r["details"].get("expected_fee") is not None]
    bad = [r["id"] for r in tr if not r["details"]["fee_checks"]]
    badf = [r["id"] for r in ml if r["details"]["expected_fee"] != r["details"]["fee"]]
    eg = {r["id"]: (r["details"]["fee"], r["details"]["size"]) for r in ml if r["id"] in ("44-T3", "87-T3")}
    rep.judge("fees", "native ML-DSA transfer fee = getFeeForMessage = simulate fee = (150 + 14,400 | 38,400) x 10 + 10/billable v1 byte",
              not bad and not badf,
              f"{len(tr)} transfers fee-checked, {len(ml)} with an ML-DSA sender against the formula"
              + (", FAILED " + ", ".join(bad + badf) if bad or badf else ", all match")
              + "; e.g. " + ", ".join(f"{k}: {v[0]} lamports at {v[1]} B" for k, v in sorted(eg.items())))
    leg = [r for r in rows if r["id"].endswith("F2")]
    ok = leg and all(r["details"].get("fee") == MIN_FEE and r["details"].get("fee_for_message") == MIN_FEE and r["pass"] for r in leg)
    rep.judge("fees", "Ed25519 legacy transfer pays the X1 minimum fee (1,500 lamports)", bool(ok),
              "; ".join(f'{r["id"]}: legacy, {r["details"].get("cu")} CU, fee {r["details"].get("fee")}, getFeeForMessage {r["details"].get("fee_for_message")}' for r in leg) or "no legacy rows")


def rpc_caps(rep, d):
    p = os.path.join(d, "rpc-caps.json")
    if not os.path.exists(p):
        rep.judge("rpc", "RPC encoded-size caps", False, "rpc-caps.json missing", missing=True)
        return
    cases = json.load(open(p))
    for name in dict.fromkeys(c["case"] for c in cases):
        cs = [c for c in cases if c["case"] == name]
        rep.judge("rpc", f"RPC refuses a {name}", all(c["ok"] for c in cs),
                  "; ".join(f'{c["method"]}: {short(c["got"], 120)}' for c in cs))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--meta", default="{}")
    a = ap.parse_args()
    meta = json.loads(a.meta)
    rep = Report()
    for r in load_jsonl(os.path.join(a.dir, "checks.jsonl")):
        rep.add(r["group"], r["feature"], r["status"], r["detail"])
    arows = native(rep, a.dir)
    tool(rep, a.dir)
    accounts_fees(rep, arows)
    rpc_caps(rep, a.dir)

    order = {g: i for i, (g, _) in enumerate(GROUPS)}
    rows = sorted(enumerate(rep.rows), key=lambda x: (order.get(x[1]["group"], 99), x[0]))
    rows = [r for _, r in rows]
    counts = {s: sum(r["status"] == s for r in rows) for s in ("PASS", "FAIL", "SKIP")}

    def cell(s):
        return str(s).replace("|", "\\|").replace("\n", " ")

    md = [f"# X1 ML-DSA feature report {meta.get('stamp', '')}", ""]
    md += [f"* RPC: `{meta.get('url')}`; node identity `{meta.get('identity')}`; version {meta.get('version')}",
           f"* genesis hash `{meta.get('genesis')}`; ledger `{meta.get('ledger')}`"
           + ("" if meta.get("local") == "1" else " (not this validator's ledger: ledger checks skipped)"),
           f"* raw output: `{a.dir}` (throwaway keys deleted)", "",
           f"**Summary: {counts['PASS']} PASS, {counts['FAIL']} FAIL, {counts['SKIP']} SKIP** ({len(rows)} checks)", ""]
    for g, title in GROUPS + [("other", "Other")]:
        gr = [r for r in rows if r["group"] == g or (g == "other" and r["group"] not in order)]
        if not gr:
            continue
        md += [f"## {title}", "", "| feature | result | detail |", "|---|---|---|"]
        md += [f"| {cell(r['feature'])} | **{r['status']}** | {cell(r['detail'])} |" for r in gr]
        md.append("")
    skips = [r for r in rows if r["status"] == "SKIP"]
    if skips:
        md += ["## SKIPs", ""] + [f"* {r['feature']}: {r['detail']}" for r in skips] + [""]
    text = "\n".join(md)
    with open(a.out, "w") as f:
        f.write(text)

    w = max(len(r["feature"]) for r in rows)
    w = min(w, 90)
    print()
    print(f"{'feature':<{w}} | result | detail")
    print("-" * (w + 1) + "|--------|" + "-" * 60)
    for r in rows:
        print(f"{short(r['feature'], w):<{w}} | {r['status']:<6} | {short(r['detail'], 220)}")
    print()
    print(f"SUMMARY: {counts['PASS']} PASS, {counts['FAIL']} FAIL, {counts['SKIP']} SKIP ({len(rows)} checks)")
    sys.exit(1 if counts["FAIL"] else 0)


if __name__ == "__main__":
    main()
