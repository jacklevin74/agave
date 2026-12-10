#!/usr/bin/env bash
# Three-node cluster report: two-node-report.sh --nodes 3 (the local-cluster
# test test_mldsa_slot_signatures_three_nodes, judged into the same table).
# Usage: mldsa-tests/three-node-report.sh [--out-dir DIR] [--no-build] [--no-unit]
exec "$(dirname "$0")/two-node-report.sh" --nodes 3 "$@"
