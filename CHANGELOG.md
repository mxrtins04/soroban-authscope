# Changelog

All notable changes to `soroban-authscope` (`mxrtins04/soroban-authscope`) and the `@soroban-authscope/*` TypeScript signing-boundary adapters are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2026-12-29

### Added

- **Protocol 30 CAP-0084 muxed-contract policy rule (`muxed_contracts`):** Policies can opt in to `ScAddress::MuxedContract` (`W...`) invocation targets by listing exact `{"contract": "C...", "id": <u64>}` pairs. Entries targeting a muxed contract without a `muxed_contracts` rule fail closed (`unsupported_policy_input`, exit `1`), unlisted `(contract, id)` pairs fail policy evaluation (`policy_fail`, exit `2`), base-contract allowlists and denylists remain enforced on the underlying `C...` contract ID, and muxed addresses in credential or delegate positions remain rejected fail-closed.
- **TypeScript pre-signing adapter packages (`adapters/`):**
  - `@soroban-authscope/core` (`0.2.0`): Runs the local `soroban-authscope` binary without a shell, validates report schema version 1 and canonical padded base64 XDR, verifies SHA-256 byte equality between checked and candidate payloads, and exposes `readCheckerVersion` / `AUTHSCOPE_VERSION`.
  - `@soroban-authscope/oz-relayer` (`0.2.0`): Gates OpenZeppelin Relayer SDK (`@openzeppelin/relayer-sdk@1.11.0`) sign-only transaction calls, blocking HTTP dispatch on policy or digest mismatch and verifying that the returned signed envelope preserves the approved transaction body.
  - `@soroban-authscope/smart-account-kit` (`0.2.0`): Gates Smart Account Kit (`smart-account-kit@0.11.1`) `signAuthEntryWithSigners` calls on contract `address` and `address_v2` credentials with explicit application-supplied context rule IDs.
- **Live Protocol 30 Testnet snapshots and property-based fuzzing:**
  - Compact offline snapshot fixture (`tests/fixtures/testnet-protocol30/capture.json`) and capture utility (`adapters/scripts/capture-testnet-auth.mjs`) covering three public compiled Protocol 30 WASM contract receipts (verified via `contractenvmetav0` and ledger-header SHA-256 checks) plus an unsigned CAP-0084 native XLM Stellar Asset Contract simulation with a 64-bit mux ID.
  - `proptest` suite (`tests/proptest_authorization.rs`) exercising arbitrary 64-bit mux IDs, signed 128-bit numeric boundaries, CAP-71 nested delegate substitutions, fee-bump digest binding, and truncated or trailing XDR bytes, alongside an automated `< 200 KiB` total fixture budget check.
- **Composite GitHub Action (`action.yml`) and dependency security policy (`deny.toml`):**
  - Root composite GitHub Action (`action.yml` backed by `scripts/run-action.sh`) supporting `check`, `check-tx`, `inspect`, and `inspect-tx` over file or inline base64 inputs, emitting `status`, `exit-code`, `xdr-sha256`, `findings-count`, and `report-path` outputs plus a step summary table.
  - `cargo-deny` configuration (`deny.toml`) and CI workflow (`.github/workflows/security.yml`) enforcing OSI-permissive dependency licenses, crates.io source pinning, yanked-crate rejection, and crate packaging dry-runs.
- **CLI version inspection and release metadata:** Added `soroban-authscope --version` (`-V`), crates.io package metadata and non-Rust tarball exclusions in `Cargo.toml`, npm package metadata across `adapters/*/package.json`, and project naming disambiguation in `README.md`.

### Changed

- **Protocol 30 crate upgrade:** Upgraded `stellar-xdr` from `28.0.0` to `30.0.0` and `soroban-sdk` from `29.0.1` to `30.0.0` (resolving `soroban-sdk 30.1.0` in `Cargo.lock`).
- **MIT license copyright header:** Replaced template placeholder fields in `LICENSE-MIT` with the repository copyright notice.

## [0.1.0] - 2026-12-07

### Added

- **Bounded XDR decoding (`XdrAuthDecoder`):** Typed `SorobanAuthorizationEntry` and `TransactionEnvelope` base64 XDR decoding with a `256 KiB` input ceiling, `64`-frame XDR reader depth limit, and canonical SHA-256 byte digests (`entry_xdr_sha256`, `envelope_xdr_sha256`).
- **Declarative schema-v1 JSON policy engine (`Policy`):** Fail-closed evaluation of `allow_contracts`, `deny_contracts`, `allow_functions`, `deny_functions`, `credential` (`source_account`, `address`, `address_v2`, and opt-in CAP-71 `address_with_delegates` trees), `max_depth`, `require_call` (exact invocation path, child count, and typed `ScVal` arguments), and strict-width `arg_bounds` (`u32`, `i32`, `u64`, `i64`, `u128`, `i128`).
- **Full `TransactionEnvelope` inspection and policy checks (`inspect-tx`, `check-tx`):** Extraction and evaluation of multi-operation, multi-entry `Tx` v1 and `TxFeeBump` envelopes indexed by `(operation_index, entry_index)`, rejecting classic non-Soroban operations by default (`unexpected_non_soroban_operations`, exit `2`) unless `--allow-non-soroban` is passed.
- **Exact-byte signing-boundary binding (`SigningGate`):** Rust API (`examples/signing_gate.rs`) and `@stellar/stellar-sdk@17.5.0` `authorizeEntry()` harness (`examples/sdk-signing-gate/`) verifying canonical XDR SHA-256 equality immediately before invoking the signer.
- **Live Testnet RPC XLM SAC fixture (`examples/testnet-rpc/`):** Protocol 30 Native XLM Stellar Asset Contract `transfer` authorization fixture with recorded RPC provenance and 1 XLM `arg_bounds` policy enforcement.
