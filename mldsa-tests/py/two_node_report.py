#!/usr/bin/env python3
"""Judge of mldsa-tests/two-node-report.sh (--nodes 2 or 3).

Inputs (in --dir): checks.jsonl, the rows and meta lines written by the
local-cluster test (test_mldsa_slot_signatures_two_nodes or
test_mldsa_slot_signatures_three_nodes); test.log, its log
(replay warnings, dead-slot datapoints); unit.log, the supporting ledger unit
tests. Writes the markdown report to --out, prints the table, and exits 1 if
any row FAILed.
"""
import argparse
import json
import os
import re
import sys
from collections import Counter

# Rows the two-node test is expected to write (the three-node test lists
# its own in the meta line "expected"); a missing one means the run stopped
# before deciding it (FAIL).
EXPECTED = [
    ("G1", "every X1 gate and alpenglow active from genesis"),
    ("C1", "two-node cluster finalizes under Alpenglow; both nodes lead rooted slots"),
    ("A1", "both nodes anchor the ML-DSA-87 key they run with"),
    ("C2", "both nodes' votes recorded on chain"),
    ("R1", "node 1 replays node 0's anchored blocks with valid ML-DSA slot signatures"),
    ("R2", "node 0 replays node 1's anchored blocks with valid ML-DSA slot signatures"),
    ("H1", "no complete, correctly signed block marked dead on its peer"),
    ("K1", "anchor rotation K1 -> K2 on node 0, one-block switch accepted by the peer"),
    ("F1", "anchored leader without a valid slot signature: blocks rejected by the peer"),
    ("F2", "cluster keeps finalizing while node 1's blocks are rejected"),
    ("K2", "blocks signed with the OLD key after the switch rejected (live)"),
]

ANSI = re.compile(r"\x1b\[[0-9;]*m")
WARN = re.compile(r"slot (\d+): ML-DSA slot signature of leader (\w+): (.*)$")
DEAD = re.compile(r'replay-stage-mark_dead_slot error="([^"]*)" slot=(\d+)i')


def load(path):
    rows, meta = [], {}
    if not os.path.exists(path):
        return rows, meta
    for line in open(path):
        line = line.strip()
        if not line:
            continue
        try:
            r = json.loads(line)
        except ValueError:
            continue
        if "meta" in r:
            meta[r["meta"]] = r["value"]
        else:
            rows.append(r)
    return rows, meta


def short(s, n):
    s = str(s)
    return s if len(s) <= n else s[: n - 3] + "..."


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--meta", default="{}")
    a = ap.parse_args()
    run = json.loads(a.meta)
    rows, meta = load(os.path.join(a.dir, "checks.jsonl"))
    log_path = os.path.join(a.dir, "test.log")
    log = [ANSI.sub("", l) for l in open(log_path, errors="replace")] if os.path.exists(log_path) else []

    nodes = int(run.get("nodes", "2"))
    if "expected" in meta:
        expected = [(rid, "") for rid in meta["expected"].split(",")]
    elif nodes == 2:
        expected = EXPECTED
    else:
        # The test stopped before it named its rows.
        expected = [("G1", "every X1 gate and alpenglow active from genesis")]
    have = {r["id"] for r in rows}
    for rid, feature in expected:
        if rid not in have:
            rows.append({"id": rid, "feature": feature or "(the test stopped before naming it)",
                         "status": "FAIL",
                         "detail": "not decided: the cluster test stopped before this check "
                                   f"(exit {run.get('test_rc')}; see {log_path})"})

    # Replay log: ML-DSA rejections by leader, and every dead-slot reason.
    # Only the faulted node's blocks after the fault slot (its anchor
    # rotation / anchor) may be rejected, and only for a missing signature.
    node = {meta.get(f"node{i}"): f"node {i}" for i in range(nodes)}
    faulted = meta.get("faulted", "node 1")
    fault = int(meta.get("fault_slot", "0") or 0)
    warns = Counter()
    before_fault = []
    for l in log:
        m = WARN.search(l)
        if not m:
            continue
        slot, leader, reason = int(m.group(1)), m.group(2), m.group(3).strip()
        who = node.get(leader, leader)
        warns[(who, reason)] += 1
        if who != faulted or slot <= fault:
            before_fault.append(f"slot {slot} {who}: {reason}")
    dead = Counter(DEAD.search(l).group(1) for l in log if DEAD.search(l))
    missing = sum(c for (w, r), c in warns.items() if w == faulted and "no signature" in r)
    rows.append({
        "id": "L1",
        "feature": f"replay log: the only ML-DSA slot-signature rejections are {faulted}'s blocks "
                   "after its fault, all for a MISSING signature",
        "status": "PASS" if fault and missing > 0 and not before_fault
        and all(w == faulted and "no signature" in r for (w, r) in warns) else "FAIL",
        "detail": (f"replay warnings by (leader, reason): "
                   f"{dict((f'{w}: {r}', c) for (w, r), c in warns.items()) or 'none'}; "
                   f"rejections of another node or before the fault slot {fault}: "
                   f"{before_fault[:10] or 'none'}; mark_dead_slot datapoints by error: "
                   f"{dict(dead) or 'none'}"),
    })

    # Supporting, not live: the ledger replay unit tests.
    unit_rc = run.get("unit_rc")
    if unit_rc == "skip":
        rows.append({"id": "U1", "feature": "ledger replay unit tests (supporting, not live)",
                     "status": "SKIP", "detail": "--no-unit"})
    else:
        ulog = os.path.join(a.dir, "unit.log")
        text = open(ulog, errors="replace").read() if os.path.exists(ulog) else ""
        res = re.findall(r"test result: (\w+)\. (\d+) passed; (\d+) failed", text)
        names = sorted(set(re.findall(r"^test (\S*mldsa_slot_signature\S*) \.\.\. ok", text, re.M)))
        other_key = [n for n in names if "other_key" in n]
        ok = unit_rc == "0" and res and int(res[-1][1]) > 0 and int(res[-1][2]) == 0
        rows.append({
            "id": "U1",
            "feature": "ledger replay unit tests (supporting, NOT live): a block signed by a key "
                       "other than the anchored one (old key) / missing / bad signature is rejected",
            "status": "PASS" if ok else "FAIL",
            "detail": (f"solana-ledger lib tests matching mldsa_slot_signature: "
                       f"{res[-1][1] + ' passed, ' + res[-1][2] + ' failed' if res else 'no result'}"
                       f" (exit {unit_rc}); other-key cases: {', '.join(other_key) or 'none'}"),
        })

    order = {rid: i for i, (rid, _) in enumerate(expected + [("L1", ""), ("U1", "")])}
    rows.sort(key=lambda r: order.get(r["id"], 99))
    counts = {s: sum(r["status"] == s for r in rows) for s in ("PASS", "FAIL", "SKIP")}

    def cell(s):
        return str(s).replace("|", "\\|").replace("\n", " ")

    name = {2: "two", 3: "three"}.get(nodes, str(nodes))
    setup = meta.get("setup") or (
        "LocalCluster, 2 validators (stake 85% / 15%), every X1 gate and Alpenglow active from "
        "genesis (upstream slot-time reductions off), "
        f"{int(run.get('tick_us', 9375)) * 64 // 1000} ms slots")
    md = [f"# X1 ML-DSA {name}-node cluster report {run.get('stamp', '')}", "",
          f"* build: commit `{run.get('commit')}`, debug test build; {setup}",
          f"* " + ", ".join(f"node {i} `{meta.get(f'node{i}')}`" for i in range(nodes))
          + f"; final root {meta.get('final_root')}; cluster start attempt "
          f"{meta.get('cluster_attempt', 'see log')}; "
          f"test time {meta.get('elapsed_s')} s; test exit {run.get('test_rc')}",
          f"* raw output: `{a.dir}` (cluster ledgers deleted)", "",
          f"**Summary: {counts['PASS']} PASS, {counts['FAIL']} FAIL, {counts['SKIP']} SKIP** "
          f"({len(rows)} checks)", "",
          "| id | check | result | detail |", "|---|---|---|---|"]
    md += [f"| {r['id']} | {cell(r['feature'])} | **{r['status']}** | {cell(r['detail'])} |"
           for r in rows]
    md.append("")
    dead_lines = [l.split("cluster-report dead: ", 1)[1].strip()
                  for l in log if "cluster-report dead: " in l]
    if dead_lines:
        md += ["## Dead slots (every blockstore)", ""] + [f"* {d}" for d in dead_lines] + [""]
    for status in ("FAIL", "SKIP"):
        sel = [r for r in rows if r["status"] == status]
        if sel:
            md += [f"## {status}s", ""] + [f"* {r['id']} {r['feature']}: {r['detail']}" for r in sel] + [""]
    with open(a.out, "w") as f:
        f.write("\n".join(md))

    w = 72
    print()
    print(f"{'id':<3} | {'check':<{w}} | result | detail")
    print("----|" + "-" * (w + 2) + "|--------|" + "-" * 60)
    for r in rows:
        print(f"{r['id']:<3} | {short(r['feature'], w):<{w}} | {r['status']:<6} | {short(r['detail'], 240)}")
    print()
    print(f"SUMMARY: {counts['PASS']} PASS, {counts['FAIL']} FAIL, {counts['SKIP']} SKIP ({len(rows)} checks)")
    sys.exit(1 if counts["FAIL"] else 0)


if __name__ == "__main__":
    main()
