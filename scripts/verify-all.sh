#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

for tool in git cargo rustc; do
    if ! command -v "$tool" >/dev/null; then
        printf 'Missing prerequisite: %s\n' "$tool" >&2
        exit 1
    fi
done

printf 'Repository HEAD: '
git rev-parse HEAD
if [[ -n "$(git status --porcelain)" ]]; then
    printf 'Checking a working tree with local changes.\n'
fi
uname -sm
rustc --version
cargo --version
cargo fmt --version
cargo clippy --version

export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}"
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
cargo test --locked --doc
cargo test --locked --all-features --all-targets

# Offline dependency, license, ban, and source policy gate when cargo-deny is installed
if command -v cargo-deny >/dev/null; then
    cargo deny --locked --offline check bans licenses sources
fi

# Signing-boundary exact-byte digest binding example
cargo run --locked --quiet --example signing_gate

# Standalone entry: inspect, positive flagship, positive live Testnet RPC fixture, negative flagship
cargo run --locked --quiet -- inspect examples/flagship/router-swap.xdr.b64
cargo run --locked --quiet -- check examples/flagship/router-swap.xdr.b64 \
    --policy examples/flagship/policy.json
cargo run --locked --quiet -- check examples/testnet-rpc/xlm-sac-transfer.xdr.b64 \
    --policy examples/testnet-rpc/policy.json

code=0
cargo run --locked --quiet -- check examples/flagship/wrong-recipient.xdr.b64 \
    --policy examples/flagship/policy.json || code=$?
if [[ "$code" -ne 2 ]]; then
    printf 'Expected policy rejection (exit 2) for wrong-recipient entry, got %s\n' "$code" >&2
    exit 1
fi

# Transaction envelope: inspect-tx, positive check-tx, negative smuggled classic op
cargo run --locked --quiet -- inspect-tx examples/flagship/router-swap-tx.xdr.b64
cargo run --locked --quiet -- check-tx examples/flagship/router-swap-tx.xdr.b64 \
    --policy examples/flagship/policy.json

code=0
cargo run --locked --quiet -- check-tx examples/flagship/smuggled-payment-tx.xdr.b64 \
    --policy examples/flagship/policy.json || code=$?
if [[ "$code" -ne 2 ]]; then
    printf 'Expected policy rejection (exit 2) for smuggled-payment envelope, got %s\n' "$code" >&2
    exit 1
fi

# Multi-entry TxFeeBump treasury scenario (2 ops, 3 entries): pass exit 0, over-cap at (1,0) exit 2
cargo run --locked --quiet -- inspect-tx examples/multi-entry-treasury/valid-feebump-tx.xdr.b64
cargo run --locked --quiet -- check-tx examples/multi-entry-treasury/valid-feebump-tx.xdr.b64 \
    --policy examples/multi-entry-treasury/policy.json

code=0
cargo run --locked --quiet -- check-tx examples/multi-entry-treasury/overcap-op1-feebump-tx.xdr.b64 \
    --policy examples/multi-entry-treasury/policy.json || code=$?
if [[ "$code" -ne 2 ]]; then
    printf 'Expected policy rejection (exit 2) for over-cap TxFeeBump, got %s\n' "$code" >&2
    exit 1
fi

# Malformed XDR must fail closed with exit 1
code=0
printf '!!!' | cargo run --locked --quiet -- check - \
    --policy examples/flagship/policy.json || code=$?
if [[ "$code" -ne 1 ]]; then
    printf 'Expected input error (exit 1) for malformed XDR, got %s\n' "$code" >&2
    exit 1
fi

# Real @stellar/stellar-sdk authorizeEntry() signing-boundary integration harness
if command -v node >/dev/null && command -v npm >/dev/null && [[ -d examples/sdk-signing-gate/node_modules ]]; then
    cargo build --locked --quiet
    npm --prefix examples/sdk-signing-gate test
    npm --prefix examples/sdk-signing-gate run demo
else
    printf 'Skipping examples/sdk-signing-gate (Node/npm or examples/sdk-signing-gate/node_modules not installed; run npm --prefix examples/sdk-signing-gate ci).\n' >&2
fi

# Relayer and Smart Account Kit adapters use the same checked Rust binary.
if command -v node >/dev/null && command -v npm >/dev/null && [[ -d adapters/node_modules ]]; then
    cargo build --locked --quiet
    npm --prefix adapters test
else
    printf 'Skipping TypeScript adapters (install with npm --prefix adapters ci --ignore-scripts).\n' >&2
fi
