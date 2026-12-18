#!/usr/bin/env bash
# Build Linux release binaries inside Ubuntu 22.04, the oldest glibc we target, so they also
# run on 24.04. Output: target-linux/<arch>/{fleet-agent,fleet-server,fleetctl}
set -euo pipefail
cd "$(dirname "$0")/.."
arch=$(docker info --format '{{.Architecture}}')
docker volume create fleet-cargo-registry >/dev/null
docker volume create fleet-cargo-target >/dev/null
docker run --rm \
  -v "$PWD":/src:ro \
  -v fleet-cargo-registry:/root/.cargo/registry \
  -v fleet-cargo-target:/target \
  -v "$PWD/target-linux":/out \
  -e CARGO_TARGET_DIR=/target \
  ubuntu:22.04 bash -euc '
    if ! command -v cc >/dev/null; then
      apt-get -qq update && DEBIAN_FRONTEND=noninteractive apt-get -qq install -y curl build-essential cmake >/dev/null
    fi
    if [ ! -x /root/.cargo/bin/cargo ]; then
      curl -sSf https://sh.rustup.rs | sh -s -- -y -q --profile minimal >/dev/null
    fi
    . /root/.cargo/env
    cd /src && cargo build --release --locked -q
    mkdir -p /out/'"$arch"'
    # Copy then rename, so binaries in use by a running lab are replaced, not overwritten.
    for b in fleet-agent fleet-server fleetctl; do
      cp /target/release/$b /out/'"$arch"'/.$b.new && mv -f /out/'"$arch"'/.$b.new /out/'"$arch"'/$b
    done
  '
echo "built into target-linux/$arch"
