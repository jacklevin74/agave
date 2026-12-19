#!/usr/bin/env bash
# X1 CI (x1-ci.yml): system packages and the repo's stable Rust toolchain.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# The upstream helper (libclang-dev on ubuntu).
"$here/install-all-deps.sh" Linux

# The "solana compiling" packages of ci/docker/Dockerfile: aws-lc-sys needs
# cmake / clang, protobuf_src (storage-proto) needs cmake and a C++ compiler,
# hidapi needs libudev.
sudo apt-get install -y --no-install-recommends \
  build-essential \
  clang \
  cmake \
  libclang-dev \
  libprotobuf-dev \
  libssl-dev \
  libudev-dev \
  llvm \
  pkg-config \
  protobuf-compiler \
  zlib1g-dev

# rust-toolchain.toml's channel (ci/rust-version.sh installs it if missing).
cd "$here/../.."
# shellcheck source=ci/rust-version.sh
source ci/rust-version.sh stable
rustup default "$rust_stable"
cargo -V
rustc -V
