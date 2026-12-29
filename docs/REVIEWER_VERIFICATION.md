# Clean-Clone Reviewer Verification Guide

Follow these steps from a clean clone to independently verify every advertised workflow without private keys, RPC endpoints, or hidden environment variables.

## Prerequisites

- Git, Bash, Rust `1.95.0` (auto-selected via `rust-toolchain.toml`, with `rustfmt` and `clippy`)
- Node.js `22.14+` and `npm` (for the SDK signing harness and TypeScript adapter tests)

## 1. Clone and install dependencies

```bash
git clone https://github.com/mxrtins04/soroban-authscope.git
cd soroban-authscope
cargo fetch --locked
npm --prefix examples/sdk-signing-gate ci
npm --prefix adapters ci --ignore-scripts
```

## 2. Run the complete automated verification suite

```bash
./scripts/verify-all.sh
```

This single script runs `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`, default and `--all-features` Rust test suites (including composite GitHub Action and Protocol 30 Testnet snapshot tests), offline `cargo-deny` license/ban/source verification (when `cargo-deny` is installed), the Rust `signing_gate` example, standalone & envelope CLI checks (positive, negative exit 2, malformed exit 1), the multi-entry `TxFeeBump` treasury scenario, the live Testnet RPC XLM SAC fixture, the `@stellar/stellar-sdk@17.5.0` `authorizeEntry()` signing harness, and the OpenZeppelin Relayer and Smart Account Kit SDK adapter tests.

To verify crates.io release tarball assembly and dependency advisories separately:

```bash
cargo package --locked --no-verify
cargo deny --locked check
```

## 3. Inspect individual flagship proofs directly

```bash
# Standalone entry: pass (exit 0) vs wrong recipient (exit 2)
cargo run --locked -- check examples/flagship/router-swap.xdr.b64 --policy examples/flagship/policy.json
cargo run --locked -- check examples/flagship/wrong-recipient.xdr.b64 --policy examples/flagship/policy.json

# Multi-entry TxFeeBump (2 ops, 3 entries): pass (exit 0) vs over-cap at (op=1, entry=0) (exit 2)
cargo run --locked -- inspect-tx examples/multi-entry-treasury/valid-feebump-tx.xdr.b64
cargo run --locked -- check-tx examples/multi-entry-treasury/valid-feebump-tx.xdr.b64 --policy examples/multi-entry-treasury/policy.json
cargo run --locked -- check-tx examples/multi-entry-treasury/overcap-op1-feebump-tx.xdr.b64 --policy examples/multi-entry-treasury/policy.json

# Classic non-Soroban op smuggling blocked (exit 2, unexpected_non_soroban_operations)
cargo run --locked -- check-tx examples/flagship/smuggled-payment-tx.xdr.b64 --policy examples/flagship/policy.json

# Real Stellar Testnet RPC simulation fixture (Protocol 30 Native XLM SAC, 1 XLM cap)
cat examples/testnet-rpc/PROVENANCE.md
cargo run --locked -- check examples/testnet-rpc/xlm-sac-transfer.xdr.b64 --policy examples/testnet-rpc/policy.json

# Real @stellar/stellar-sdk authorizeEntry() signing harness (proves signCallCount === 1 on pass, 0 on all rejects/mutations)
npm --prefix examples/sdk-signing-gate test
npm --prefix examples/sdk-signing-gate run demo

# TypeScript adapters: local SDK-backed sign-only tests
cargo build --locked
npm --prefix adapters test
```
