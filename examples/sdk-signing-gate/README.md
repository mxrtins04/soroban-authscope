# Stellar SDK Signing-Boundary Integration (`examples/sdk-signing-gate`)

This integration harness demonstrates using **Soroban AuthScope** immediately before calling **`@stellar/stellar-sdk`'s official `authorizeEntry()`** signing method (`@stellar/stellar-sdk@17.5.0`).

## Why `@stellar/stellar-sdk` (Node.js)?

The Rust `soroban-sdk` crate targets smart-contract compilation and host testing; it does not expose a client-side `authorizeEntry` signer. `@stellar/stellar-sdk` provides the canonical Stellar client signing API (`authorizeEntry(entry, keypair, validUntilLedgerSeq, networkPassphrase)`), which builds the protocol `HashIdPreimage::SorobanAuthorization` preimage, hashes it with the network passphrase, signs it with Ed25519, and populates `SorobanAddressCredentials.signature`.

## Semantic distinction: canonical XDR digest vs. protocol signing hash

- **`entry_xdr_sha256` (AuthScope):** SHA-256 of the canonical serialized `SorobanAuthorizationEntry` XDR bytes (`entry.toXDR()`). Its sole purpose is to bind the policy decision to the exact authorization object evaluated.
- **Protocol signing hash (`authorizeEntry`):** SHA-256 of `HashIdPreimage::SorobanAuthorization` (which includes `networkId`, `nonce`, `signatureExpirationLedger`, and `invocation`). AuthScope does **not** compute or sign this preimage.

## Reproduce

1. Build the `soroban-authscope` binary from the repository root:

```bash
cargo build --locked
```

2. Install dependencies and run the instrumented test suite and demo:

```bash
npm --prefix examples/sdk-signing-gate ci
npm --prefix examples/sdk-signing-gate test
npm --prefix examples/sdk-signing-gate run demo
```

## Expected output

- `npm --prefix examples/sdk-signing-gate test`: 3 test suites pass, proving:
  - Valid entry → `policy_pass`, canonical SHA-256 match, `authorizeEntry` called **1 time**, non-void Ed25519 signature attached.
  - Changed recipient, swapped entry at signing boundary (`DIGEST_MISMATCH`), altered invocation tree, `+1 stroop` over-cap Testnet XLM SAC entry, `CreateContractV2HostFn`, mutated parent `TransactionEnvelope` (`ENVELOPE_DIGEST_MISMATCH`), and missing `(op, entry)` slot → all fail closed with **`authorizeEntry` called 0 times**.
- `npm --prefix examples/sdk-signing-gate run demo`: prints `[PASS]` with `entry_xdr_sha256` and `scvVec` signature, followed by `[BLOCKED] DIGEST_MISMATCH` on the swapped entry.

## What this proves and does NOT prove

- **Proves:** A real Stellar SDK signing flow (`authorizeEntry`) can gate signing on AuthScope's fail-closed policy decision and canonical XDR SHA-256 digest, blocking disallowed, unsupported, or swapped XDR objects before the signer is invoked.
- **Does NOT prove:** On-chain transaction validity, signature acceptance by Stellar Core, account threshold sufficiency, or elimination of every possible TOCTOU bug outside the verified signing boundary. Uses a deterministic ephemeral test keypair (`0x42` seed) and performs zero network broadcasts.
