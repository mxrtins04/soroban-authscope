# External Technical Review Brief (Draft — Not Sent)

**Target reviewers:** Stellar relayer / wallet engineers (specifically maintainers or contributors familiar with `OpenZeppelin/openzeppelin-relayer` or `stellar/smart-account-kit`).  
**Repository:** `https://github.com/mxrtins04/soroban-authscope`  
**Status:** Draft prepared for future independent technical review. Not sent; no external adoption claimed.

## 1. Problem & Workflow

When a Stellar relayer or wallet receives an unsigned or partially signed Soroban `TransactionEnvelope` or standalone `SorobanAuthorizationEntry` from an upstream dApp, user, or AI agent, the signer needs to enforce application-specific rules (allowed contracts, contract/function pairs, CAP-71 delegate trees, invocation depth, exact paths, strict-width `ScVal` numeric bounds, and blocking smuggled classic operations) **before** calling its KMS/Ed25519/passkey signer.

Soroban AuthScope is an offline, fail-closed pre-signing policy gate that evaluates supplied XDR against a declarative schema-v1 JSON policy and returns a canonical XDR SHA-256 digest (`entry_xdr_sha256` / `envelope_xdr_sha256`) so the caller can bind the policy decision to the exact object passed into its signer.

## 2. Proposed Integration Seam (`OpenZeppelin/openzeppelin-relayer`)

Inspected against `OpenZeppelin/openzeppelin-relayer@668fb11eb4a8a547e9831674750ae9753bc91fb7`:

- **Seam:** `StellarSignTrait::sign_xdr_transaction(&self, unsigned_xdr: &str, network_passphrase: &str)` in `src/services/signer/stellar/mod.rs:116-135` (unified facade over `Local`, `Vault`, `GoogleCloudKms`, `AwsKms`, and `Turnkey` signers; also reachable right before `sign_fee_bump_transaction` in `src/domain/transaction/stellar/prepare/fee_bump.rs:81`).
- **Integration shape:** A thin decorator around `StellarSigner` that calls `SigningGate::evaluate_envelope_base64(unsigned_xdr, &policy, false)`, confirms `envelope_xdr_sha256` against the canonical re-encoded bytes, and forwards only the verified canonical XDR to the inner signer backend — without altering channel accounts, sequence lanes, or KMS backends.
- **Isolated prototype:** [tests/relayer_signer_adapter_test.rs](../tests/relayer_signer_adapter_test.rs) (plus JS SDK `authorizeEntry()` harness in [examples/sdk-signing-gate/](../examples/sdk-signing-gate/README.md)).

## 3. Explicit Limitations

- AuthScope performs **no** cryptographic signature verification, threshold checks, nonce/expiry validation, or Soroban runtime simulation (`credential_verification` and `runtime_authorization` are always `not_checked`).
- `entry_xdr_sha256` / `envelope_xdr_sha256` binds the policy decision to canonical XDR bytes; it is **not** the protocol `HashIdPreimageSorobanAuthorization` signing hash.
- AuthScope currently pins `stellar-xdr 28.0.0` (matching `soroban-sdk 29.0.1`), whereas `openzeppelin-relayer@668fb11e` uses `stellar-xdr 30.0.0`. Protocol 30 CAP-0084 `SC_ADDRESS_TYPE_MUXED_CONTRACT` (`W...`) addresses currently fail closed at decode time.
- Multi-entry `check-tx` currently applies one uniform policy file to every extracted authorization entry.

## 4. Questions for an External Reviewer

1. In a production Stellar fee-bump relayer, is a `StellarSignTrait::sign_xdr_transaction` decorator the right enforcement seam, or should policy checks happen earlier during `prepare_transaction_impl` before sequence/lane allocation?
2. For multi-operation envelopes with heterogeneous signers or contracts, would per-contract or per-signer policy routing be required before a relayer operator would adopt declarative policies?
3. Is upgrading `soroban-authscope` to `stellar-xdr 30.0.0` (supporting CAP-0084 `MuxedContract` addresses) a hard prerequisite for relayer adoption today?
