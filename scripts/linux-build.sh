#!/bin/bash
set -euo pipefail

docker run --rm \
  --platform linux/amd64 \
  --user "$(id -u):$(id -g)" \
  -v "$PWD":/app \
  -w /app \
  -e CARGO_TARGET_DIR=/app/target/linux-amd64 \
  -e CARGO_HOME=/app/target/linux-amd64/cargo-home \
  rust:1.100.1-bookworm \
  cargo build --release
