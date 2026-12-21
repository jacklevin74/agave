#!/usr/bin/env bash
# X1 CI (x1-ci.yml): make room on a GitHub-hosted ubuntu runner (~14 GB free
# out of the box) for the debug target directories of solana-core and friends.
set -uo pipefail

df -h /
# Preinstalled SDKs and tool caches that the Rust build never uses.
sudo rm -rf \
  /usr/local/lib/android \
  /usr/share/dotnet \
  /opt/ghc \
  /usr/local/.ghcup \
  /opt/hostedtoolcache/CodeQL \
  /usr/share/swift \
  /usr/local/share/boost \
  /usr/local/share/powershell \
  /usr/local/share/chromium \
  /usr/local/lib/node_modules \
  /opt/microsoft \
  /opt/google \
  /opt/az \
  || true
sudo docker image prune --all --force > /dev/null 2>&1 || true
df -h /
