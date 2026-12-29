# Architecture

Soroban AuthScope is a fail-closed, offline pre-signing policy gate built directly on `stellar-xdr 30.0.0`.

## Core pipeline

1. **Bounded XDR decoding (`src/xdr_decoder.rs`):**
   - `XdrAuthDecoder::decode_entry_base64` and `decode_envelope_base64` parse base64 XDR into generated `stellar_xdr::SorobanAuthorizationEntry` and `TransactionEnvelope` types under strict resource limits (`MAX_INPUT_BYTES = 256 KiB`, `MAX_XDR_DEPTH = 64`).
   - Unknown discriminants, trailing bytes, truncated buffers, or limit violations fail closed with structured error statuses (`empty_input`, `input_limit_exceeded`, `invalid_or_unsupported_xdr`).
   - `entry_sha256_hex` and `envelope_sha256_hex` serialize the decoded protocol structure to canonical XDR bytes (`to_xdr`) and compute lowercase hex SHA-256 digests.

2. **Transaction-envelope extraction (`src/envelope.rs`):**
   - `EnvelopeAuthSet::extract` accepts `TransactionEnvelope::Tx` (`tx_v1`) and `TransactionEnvelope::TxFeeBump` (`tx_fee_bump`, unwrapping `FeeBumpTransactionInnerTx::Tx`), and explicitly rejects `TransactionEnvelope::TxV0` (`unsupported_envelope`).
   - Iterates every operation in order, indexing extracted `InvokeHostFunctionOp::auth` entries by `(operation_index, entry_index)` alongside each entry's `entry_xdr_sha256` and the parent `envelope_xdr_sha256`.
   - Records `non_soroban_operation_indices`; by default (`allow_non_soroban = false`), any classic non-Soroban operation causes `unexpected_non_soroban_operations` (exit `2`) so classic payments or account changes cannot be smuggled alongside an approved Soroban auth entry.

3. **Declarative policy evaluation (`src/policy.rs`):**
   - `Policy::from_json` validates schema version 1, 1–64 rules, unknown fields (`deny_unknown_fields`), unique rule IDs, canonical contract/account addresses, unique required paths, unique `(path, arg_index)` numeric bounds, and valid `min <= max` integer ranges without overflow.
   - `Policy::evaluate` walks `root_invocation` in preorder, evaluating contract/function allowlists and denylists, opt-in CAP-0084 `muxed_contracts` (`(contract, id)` pairs), `max_depth`, `require_call` (exact path, typed `ScVal` args, child count), and `arg_bounds` (strict-width inclusive bounds across `u32`, `i32`, `u64`, `i64`, `u128`, `i128` with zero cross-width coercion).
   - Evaluates credentials (`source_account`, `address`, `address_v2`, and opt-in CAP-71 `address_with_delegates` exact ordered delegate trees). Unopted delegated credentials, unopted muxed-contract invocation targets, contract-creation host functions, and non-account/non-contract credential or delegate addresses abort with `unsupported_policy_input` (exit `1`).

4. **Signing-boundary binding (`src/signing_boundary.rs`):**
   - `SigningGate::evaluate_entry_base64` and `evaluate_envelope_base64` return a `BoundEntryDecision` / `BoundEnvelopeDecision` only on `policy_pass`.
   - Callers invoke `verify_signing_bytes` (or `verify_entry_at` for multi-entry envelopes) immediately before signing so any swap or mutation between policy check and signing fails closed with `DigestMismatch`.

## Explicit separation from runtime & legacy paths

- Policy compliance is independent of authentication: AuthScope does not build signing preimages, verify signatures, check account thresholds, inspect ledger state, or invoke `__check_auth`.
- `tests/stellar_asset_test.rs` independently exercises the native `soroban-sdk 30.1.0` host's built-in Stellar Asset Contract with `Env::set_auths` to verify host-level argument enforcement separately from offline policy checks.
- The legacy `host-capture` mock SDK demo (`src/host_capture.rs`, using `mock_all_auths()`) is disabled in default builds and gated behind `--features legacy-mock-demo`.

## Protocol references

- [Stellar transaction & authorization XDR](https://github.com/stellar/stellar-xdr/blob/main/Stellar-transaction.x)
- [Stellar contract value XDR](https://github.com/stellar/stellar-xdr/blob/main/Stellar-contract.x)
- [JS Stellar SDK Protocol 27 Soroban auth migration](https://stellar.github.io/js-stellar-sdk/migration/protocol-27-soroban-auth/)
