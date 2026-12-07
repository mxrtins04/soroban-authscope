# External Validation Research

This document records source-code compatibility research against independent public Stellar/Soroban relayer and wallet repositories.

> **Status distinction:**
> - **Research:** Source inspection and architecture mapping.
> - **Prototype integration:** Isolated adapter/harness inside `soroban-authscope` mirroring an external interface without modifying the external repository.
> - **Tested integration:** Code running inside the external repository's own test suite.
> - **External adoption:** Merged or deployed by an external maintainer.
>
> Current status for all targets below: **Research** (plus one **isolated prototype adapter** for `OpenZeppelin/openzeppelin-relayer`). **Tested upstream integration and external adoption remain unclaimed.** No external PRs, issues, or maintainer outreach were sent.

## 1. OpenZeppelin Relayer (`OpenZeppelin/openzeppelin-relayer`) — Primary Target

- **Inspected revision:** `668fb11eb4a8a547e9831674750ae9753bc91fb7` (shallow read-only checkout inspected on Dec 7, 2026).
- **Stack & XDR version:** Rust; `Cargo.toml:103` pins `stellar-xdr = { version = "30.0.0", features = ["std", "serde", "serde_json", "base64"] }`.
- **Actual code paths inspected:**
  - **XDR ingestion & decoding:** `src/domain/transaction/stellar/prepare/unsigned_xdr.rs:288`, `src/domain/transaction/stellar/prepare/soroban_gas_abstraction.rs:86`, and `src/domain/transaction/stellar/prepare/fee_bump.rs:96-119` (`extract_inner_transaction`) parse base64 `TransactionEnvelope` XDR.
  - **Fee-bump construction & signing dispatch:** `src/domain/transaction/stellar/prepare/fee_bump.rs:73-82,131-150` builds `FeeBumpTransactionEnvelope` and passes serialized `fee_bump_xdr` into `sign_fee_bump_transaction`.
  - **Signer selection & signing:** `src/services/signer/stellar/mod.rs:81-135` defines `StellarSigner` (`Local`, `Vault`, `GoogleCloudKms`, `AwsKms`, `Turnkey`), implementing `Signer::sign_transaction` and `StellarSignTrait::sign_xdr_transaction(&self, unsigned_xdr: &str, network_passphrase: &str)`.
- **Identified integration point:** A thin decorator around `StellarSigner` (wrapping `StellarSignTrait::sign_xdr_transaction` or invoked immediately before `sign_fee_bump_transaction`) can evaluate `unsigned_xdr` via `SigningGate::evaluate_envelope_base64`, verify `envelope_xdr_sha256`, and forward only the verified canonical XDR to the inner signer backend — without altering the channel-account pool, lane manager, or KMS backends.
- **Version compatibility finding:** Because `openzeppelin-relayer` uses `stellar-xdr 30.0.0` while `soroban-authscope` currently pins `stellar-xdr 28.0.0` (matching `soroban-sdk 29.0.1`), passing `unsigned_xdr: &str` across the decorator boundary avoids Rust type conflicts today; however, any Protocol 30 CAP-0084 `MuxedContract` (`W...`) address in an envelope will fail closed until AuthScope upgrades to `stellar-xdr 30.0.0`.
- **Isolated prototype demonstrated:** [tests/relayer_signer_adapter_test.rs](file:///home/mxr/martins/soroban-authscope/tests/relayer_signer_adapter_test.rs) implements a `PolicyGatedRelayerSigner` decorator mirroring `StellarSignTrait::sign_xdr_transaction`, proving valid `Tx` v1 and `TxFeeBump` envelopes invoke the inner signer while smuggled classic `Payment` ops and malformed XDR are blocked with `call_count == 0`.
- **Unresolved / requires permission:** Running inside `openzeppelin-relayer`'s own workspace, KMS/Turnkey/Vault integration tests, and maintainer design review.

## 2. Stellar Smart Account Kit (`stellar/smart-account-kit`) — Secondary Target

- **Stack:** TypeScript / JavaScript SDK (paired with `OpenZeppelin/stellar-contracts`).
- **Identified integration point:** Low-level `signAuthEntry(entry, signer, options)` in split client/relayer signing flows.
- **Compatibility finding:** Our real `@stellar/stellar-sdk@17.5.0` signing harness in [examples/sdk-signing-gate/](../examples/sdk-signing-gate/README.md) proves the exact JavaScript/Node.js signing-boundary pattern (`soroban-authscope check` → `entry_xdr_sha256` verification → `authorizeEntry`). Browser-native integration would additionally require compiling `soroban-authscope`'s core to `wasm32`.
- **Status:** Research + standalone `@stellar/stellar-sdk` signing harness; no upstream integration or adoption claimed.

## 3. Soneso Stellar Agent Wallet (`Soneso/stellar-agent-wallet`)

- **Stack:** CLI (`stellar-agent`) + MCP server (`stellar-agent-mcp`).
- **Identified integration point:** External pre-signing hook running `soroban-authscope check-tx` on assembled envelopes before the local agent wallet signs.
- **Status:** Research only; external adoption unclaimed.
