#!/usr/bin/env bash
# X1 CI (x1-ci.yml): clippy on the crates X1 touches, all targets, with the
# features the X1 tests use (incl. x1-test-hooks). --no-deps lints only these
# crates, not their workspace path dependencies.
#
# One clippy run (one build); x1-ci-clippy-report.py then denies warnings in
# every package except the lenient ones below, whose warnings are reported as
# annotations only.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

packages=(
  agave-votor
  agave-votor-transport
  solana-gossip
  solana-core
  solana-runtime
  solana-streamer
  solana-tpu-client-next
  x1-mldsa-pq
  x1-mldsa-identity
  x1-mldsa-account
  x1-mldsa-verify
  x1-mldsa-program
  agave-validator
)

# Packages with lints from newer clippy (1.99) that were already there when
# this job was added; they are reported, not denied. Remove a package from
# this list once it is clean.
#   solana-runtime     bank/tests.rs: needless_borrow (2)
#   x1-mldsa-account   chunks_exact_to_as_chunks (lib), collapsible_if (2 examples)
#   x1-mldsa-identity  keypair.rs: collapsible_if
#   x1-mldsa-program   chunks_exact_to_as_chunks (3)
lenient=(
  solana-runtime
  x1-mldsa-account
  x1-mldsa-identity
  x1-mldsa-program
)

features=(
  agave-votor/agave-unstable-api
  agave-votor/dev-context-only-utils
  agave-votor-transport/agave-unstable-api
  agave-votor-transport/dev-context-only-utils
  solana-gossip/agave-unstable-api
  solana-gossip/dev-context-only-utils
  solana-core/agave-unstable-api
  solana-core/dev-context-only-utils
  solana-runtime/agave-unstable-api
  solana-runtime/dev-context-only-utils
  solana-streamer/agave-unstable-api
  solana-streamer/dev-context-only-utils
  solana-tpu-client-next/agave-unstable-api
  solana-tpu-client-next/dev-context-only-utils
  x1-mldsa-pq/quic
  x1-mldsa-pq/x1-test-hooks
  agave-validator/agave-unstable-api
  agave-validator/x1-test-hooks
)

pkg_args=()
for p in "${packages[@]}"; do
  pkg_args+=(-p "$p")
done

out="${CARGO_TARGET_DIR:-target}/x1-ci-clippy.json"
mkdir -p "$(dirname "$out")"
status=0
cargo clippy --no-deps --all-targets "${pkg_args[@]}" \
  --features "$(IFS=,; echo "${features[*]}")" \
  --message-format=json-diagnostic-rendered-ansi > "$out" || status=$?

python3 "$here/x1-ci-clippy-report.py" "$out" "$status" "${lenient[@]}"
