# External Technical Review Brief (Draft, Not Sent)

**Target reviewers:** Stellar relayer and wallet engineers (specifically maintainers or contributors familiar with `OpenZeppelin/openzeppelin-relayer` or `stellar/smart-account-kit`).  
**Repository:** `https://github.com/mxrtins04/soroban-authscope`  
**Status:** Draft prepared for future independent technical review. Not sent; no external adoption claimed.

## 1. Problem & Workflow

When a Stellar relayer or wallet receives an unsigned or partially signed Soroban `TransactionEnvelope` or standalone `SorobanAuthorizationEntry` from an upstream dApp, user, or AI agent, the signer needs to enforce application-specific rules (allowed contracts, contract/function pairs, CAP-0084 muxed-contract `(contract, id)` targets, CAP-71 delegate trees, invocation depth, exact paths, strict-width `ScVal` numeric bounds, and blocking smuggled classic operations) **before** calling its KMS, Ed25519, or passkey signer.

Soroban AuthScope (`mxrtins04/soroban-authscope`) is an offline, fail-closed pre-signing policy gate that evaluates supplied XDR against a declarative schema-v1 JSON policy and returns a canonical XDR SHA-256 digest (`entry_xdr_sha256` / `envelope_xdr_sha256`) so the caller can bind the policy decision to the exact object passed into its signer.

## 2. Proposed Integration Seams

Inspected against `OpenZeppelin/openzeppelin-relayer@668fb11eb4a8a547e9831674750ae9753bc91fb7` and `stellar/smart-account-kit@0.11.1`:

- **Rust Relayer seam:** `StellarSignTrait::sign_xdr_transaction(&self, unsigned_xdr: &str, network_passphrase: &str)` in `src/services/signer/stellar/mod.rs:116-135` (unified facade over `Local`, `Vault`, `GoogleCloudKms`, `AwsKms`, and `Turnkey` signers; also reachable right before `sign_fee_bump_transaction` in `src/domain/transaction/stellar/prepare/fee_bump.rs:81`).
- **Integration shape:** A thin decorator around `StellarSigner` that calls `SigningGate::evaluate_envelope_base64(unsigned_xdr, &policy, false)`, confirms `envelope_xdr_sha256` against the canonical re-encoded bytes, and forwards only the verified canonical XDR to the inner signer backend without altering channel accounts, sequence lanes, or KMS backends.
- **SDK adapters:** [tests/relayer_signer_adapter_test.rs](../tests/relayer_signer_adapter_test.rs) demonstrates the Rust `StellarSignTrait` decorator, while [`@soroban-authscope/oz-relayer`](../adapters/oz-relayer/README.md) and [`@soroban-authscope/smart-account-kit`](../adapters/smart-account-kit/README.md) gate `@openzeppelin/relayer-sdk@1.11.0` and `smart-account-kit@0.11.1` sign-only calls in TypeScript.

## 3. Explicit Limitations

- AuthScope performs **no** cryptographic signature verification, threshold checks, nonce/expiry validation, or Soroban runtime simulation (`credential_verification` and `runtime_authorization` are always `not_checked`).
- `entry_xdr_sha256` / `envelope_xdr_sha256` binds the policy decision to canonical XDR bytes; it is **not** the protocol `HashIdPreimageSorobanAuthorization` signing hash.
- AuthScope pins `stellar-xdr 30.0.0` (matching `openzeppelin-relayer@668fb11e`) and `soroban-sdk 30.1.0`. CAP-0084 `ScAddress::MuxedContract` (`W...`) invocation targets require an explicit `muxed_contracts` opt-in rule; muxed addresses in credential or delegate positions fail closed (`unsupported_policy_input`).
- Multi-entry `check-tx` currently applies one uniform policy file to every extracted authorization entry.

## 4. Questions for an External Reviewer

1. In a production Stellar fee-bump relayer, is a `StellarSignTrait::sign_xdr_transaction` decorator the right enforcement seam, or should policy checks happen earlier during `prepare_transaction_impl` before sequence and lane allocation?
2. For multi-operation envelopes with heterogeneous signers or contracts, would per-contract or per-signer policy routing be required before a relayer operator adopts declarative policies?
3. For browser-based Smart Account Kit integrations, is a `wasm32` build of `SigningGate` and `Policy::evaluate` preferable to running the pre-signing check in a backend signing service?
