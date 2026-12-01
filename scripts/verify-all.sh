#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/home/mxr/.cache/soroban29-target}"

echo "1/4 Running full soroban-authscope Rust, XDR, host-capture & E2E test suite..."
cargo test -j 2
rm -rf test_snapshots

echo "2/4 Running live Soroban host multi-contract auth capture (DemoRouter -> DemoInnerVault)..."
cargo run -q -- host-capture --max-depth 2 --format markdown >/dev/null

echo "3/4 Verifying --deny-function policy blocks nested vault deposit (expect exit 2)..."
set +e
cargo run -q -- host-capture --deny-function deposit --format sarif >/dev/null
RC=$?
set -e
if [ "$RC" -ne 2 ]; then
  echo "Expected exit code 2 when --deny-function deposit triggers, got $RC" >&2
  exit 1
fi

echo "4/4 Verifying --allow-function allowlist passes on permitted calls (expect exit 0)..."
cargo run -q -- host-capture --allow-function route_deposit --allow-function deposit --format json >/dev/null

echo "All soroban-authscope verification checks passed."
