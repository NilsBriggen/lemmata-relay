#!/usr/bin/env bash
# Build the Linux x86_64 release binary inside rust:1-bookworm (glibc 2.36), so it runs in the
# bookworm-based runtime image. Runs on YOUR machine, never on the VPS.
#
# Output: dist/lemmata-relay   (stripped, ~10 MB)
# Cargo registry and target dir live in docker volumes, so rebuilds are incremental (seconds).
set -euo pipefail
cd "$(dirname "$0")/.."

BUILDER_IMAGE="${BUILDER_IMAGE:-rust:1-bookworm}"
mkdir -p dist

docker run --rm \
  -v "$PWD":/src:ro \
  -v "$PWD/dist":/out \
  -v lemmata-relay-cargo:/cargo \
  -v lemmata-relay-target:/target \
  -e CARGO_HOME=/cargo \
  -e CARGO_TARGET_DIR=/target \
  -e HOST_UID="$(id -u)" -e HOST_GID="$(id -g)" \
  -w /src \
  "$BUILDER_IMAGE" \
  bash -euo pipefail -c '
    cargo build --release --locked --bin lemmata-relay
    install -m 0755 /target/release/lemmata-relay /out/lemmata-relay
    chown "$HOST_UID:$HOST_GID" /out/lemmata-relay
  '

ls -lh dist/lemmata-relay
