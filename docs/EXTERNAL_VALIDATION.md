# External Validation Research

This document records source-code compatibility research against independent public Stellar/Soroban relayer and wallet repositories.

> **Status distinction:**
> - **Research:** Source inspection and architecture mapping.
> - **Prototype integration:** Isolated adapter/harness inside `soroban-authscope` mirroring an external interface without modifying the external repository.
> - **Tested integration:** Code running inside the external repository's own test suite.
> - **External adoption:** Merged or deployed by an external maintainer.
>
> Current status: local SDK-backed adapter tests for OpenZeppelin Relayer and Smart Account Kit, and source research for the remaining target. **Tested upstream integration and external adoption remain unclaimed.** No external PRs, issues, or maintainer outreach were sent.

## 1. OpenZeppelin Relayer (`OpenZeppelin/openzeppelin-relayer`) — Primary Target

- **Inspected revision:** `668fb11eb4a8a547e9831674750ae9753bc91fb7` (shallow read-only checkout inspected on Dec 7, 2026).
- **Stack & XDR version:** Rust; `Cargo.toml:103` pins `stellar-xdr = { version = "30.0.0", features = ["std", "serde", "serde_json", "base64"] }`.
- **Actual code paths inspected:**
  - **XDR ingestion & decoding:** `src/domain/transaction/stellar/prepare/unsigned_xdr.rs:288`, `src/domain/transaction/stellar/prepare/soroban_gas_abstraction.rs:86`, and `src/domain/transaction/stellar/prepare/fee_bump.rs:96-119` (`extract_inner_transaction`) parse base64 `TransactionEnvelope` XDR.
  - **Fee-bump construction & signing dispatch:** `src/domain/transaction/stellar/prepare/fee_bump.rs:73-82,131-150` builds `FeeBumpTransactionEnvelope` and passes serialized `fee_bump_xdr` into `sign_fee_bump_transaction`.
  - **Signer selection & signing:** `src/services/signer/stellar/mod.rs:81-135` defines `StellarSigner` (`Local`, `Vault`, `GoogleCloudKms`, `AwsKms`, `Turnkey`), implementing `Signer::sign_transaction` and `StellarSignTrait::sign_xdr_transaction(&self, unsigned_xdr: &str, network_passphrase: &str)`.
- **Identified integration point:** A thin decorator around `StellarSigner` (wrapping `StellarSignTrait::sign_xdr_transaction` or invoked immediately before `sign_fee_bump_transaction`) can evaluate `unsigned_xdr` via `SigningGate::evaluate_envelope_base64`, verify `envelope_xdr_sha256`, and forward only the verified canonical XDR to the inner signer backend — without altering the channel-account pool, lane manager, or KMS backends.
- **Version compatibility:** AuthScope uses `stellar-xdr 30.0.0` and passes canonical base64 XDR across the adapter boundary. CAP-0084 invocation targets are opt-in under `muxed_contracts`.
- **Isolated prototype demonstrated:** [tests/relayer_signer_adapter_test.rs](../tests/relayer_signer_adapter_test.rs) implements a `PolicyGatedRelayerSigner` decorator mirroring `StellarSignTrait::sign_xdr_transaction`, proving valid `Tx` v1 and `TxFeeBump` envelopes invoke the inner signer while smuggled classic `Payment` ops and malformed XDR are blocked with `call_count == 0`.
- **SDK adapter:** [TypeScript Relayer package](../adapters/oz-relayer/README.md) invokes OpenZeppelin Relayer SDK 1.11.0 against an isolated local signer, preserving the verified envelope body across the sign-transaction response.
- **Remaining validation:** Running inside `openzeppelin-relayer`'s own workspace, KMS/Turnkey/Vault integration tests, and maintainer design review.

## 2. Stellar Smart Account Kit (`stellar/smart-account-kit`) — Secondary Target

- **Stack:** TypeScript / JavaScript SDK (paired with `OpenZeppelin/stellar-contracts`).
- **Identified integration point:** Low-level base64 `signAuthEntry(entry, options)` in custom signing flows.
- **Compatibility finding:** Our real `@stellar/stellar-sdk@17.5.0` signing harness in [examples/sdk-signing-gate/](../examples/sdk-signing-gate/README.md) proves the exact JavaScript/Node.js signing-boundary pattern (`soroban-authscope check` → `entry_xdr_sha256` verification → `authorizeEntry`). Browser-native integration would additionally require compiling `soroban-authscope`'s core to `wasm32`.
- **SDK adapter:** [TypeScript Smart Account Kit package](../adapters/smart-account-kit/README.md) uses Smart Account Kit 0.11.1's real `signAuthEntryWithSigners` helper and an isolated Ed25519 signer. Context rule IDs are explicitly supplied by the application. These tests use contract address-v2 credentials without a deployed wallet.

## 3. Soneso Stellar Agent Wallet (`Soneso/stellar-agent-wallet`)

- **Stack:** CLI (`stellar-agent`) + MCP server (`stellar-agent-mcp`).
- **Identified integration point:** External pre-signing hook running `soroban-authscope check-tx` on assembled envelopes before the local agent wallet signs.
- **Status:** Research only; external adoption unclaimed.
