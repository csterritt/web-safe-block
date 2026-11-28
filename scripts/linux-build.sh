#!/bin/bash
set -euo pipefail

docker run --rm \
  --platform linux/amd64 \
  -v "$PWD":/app \
  -w /app \
  -e CARGO_TARGET_DIR=/app/target/linux-amd64 \
  rust:bookworm \
  cargo build --release
