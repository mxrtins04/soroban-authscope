# Soroban AuthScope

**A pre-signing policy gate for Soroban wallets and relayers (`mxrtins04/soroban-authscope`), evaluating authorization XDR against application-defined rules and binding decisions to the exact bytes checked.**

> **Project identity & naming note:** This repository (`mxrtins04/soroban-authscope`, Rust crate `soroban-authscope` and npm workspace packages `@soroban-authscope/core`, `@soroban-authscope/oz-relayer`, and `@soroban-authscope/smart-account-kit`) is an offline pre-signing XDR policy gate and canonical SHA-256 signing-boundary wrapper for Stellar wallets, relayers, and CI pipelines. It is an independent project and is unrelated to `SoraForge/Soroban-AuthScope`, which focuses on contract-side `require_auth` scope analysis rather than pre-signing wallet or relayer XDR policy enforcement.

## Why AuthScope

- **Who uses it:** Soroban wallet developers, relayer and fee-bump service operators, signing-service teams, and smart-account or contract engineers running CI checks.
- **When in the workflow:** Immediately **before signing or submitting** authorization XDR received from an upstream dApp, agent, or RPC simulation response.
- **What input it evaluates:** Base64-encoded Stellar XDR for either a standalone `SorobanAuthorizationEntry` (`inspect` / `check`) or a full `TransactionEnvelope` (`inspect-tx` / `check-tx`, supporting `Tx` v1 and `TxFeeBump`).
- **What rules you can enforce:** Declarative schema-v1 JSON policies supporting contract and contract/function allowlists and denylists, CAP-0084 `muxed_contracts` (`W...` target contract + 64-bit mux ID opt-in), credential kind/address and CAP-71 `address_with_delegates` tree pinning, invocation-depth caps, exact invocation-path + child-count + typed `ScVal` argument matching, and strict-width inclusive numeric bounds (`arg_bounds`).
- **What the output establishes:** A deterministic JSON decision (`policy_pass` exit `0`, `policy_fail` exit `2`, error/unsupported exit `1`) with exact failing `rule_id` and invocation `path`, plus canonical XDR SHA-256 digests (`entry_xdr_sha256` / `envelope_xdr_sha256`) so the consuming wallet or relayer can verify the exact bytes handed to its signer.
- **What it explicitly does NOT establish:** AuthScope does **not** replace the Stellar SDK, verify cryptographic signatures, check account thresholds/nonces/expiry, prove Soroban runtime authorization, validate transaction fees or ledger state, or establish economic safety. Both `credential_verification` and `runtime_authorization` are always `not_checked`.
- **Protocol 30 / XDR boundary (explicitly constrained):** The lockfile pins `stellar-xdr 30.0.0` and `soroban-sdk 30.1.0`. CAP-71 `AddressV2` and `AddressWithDelegates`, `Tx` v1, and `TxFeeBump` are supported. CAP-0084 muxed-contract invocation targets require an explicit `muxed_contracts` rule pinning the base contract and mux ID; unsupported credential and delegate address variants fail closed.
- **Live Testnet snapshots:** Three public Protocol 30 WASM contract receipts and an unsigned CAP-0084 simulation are retained with offline replay and property tests. See [capture and replay](docs/TESTNET_PROTOCOL30.md).

```text
Upstream XDR (Entry or TxEnvelope)
        │
        ▼
  soroban-authscope check / check-tx --policy policy.json
        │   • typed stellar-xdr 30 decoding (256 KiB / depth 64 bounds)
        │   • fail-closed declarative policy evaluation
        │   • canonical XDR SHA-256 digest (entry_xdr_sha256 / envelope_xdr_sha256)
        ▼
  Wallet / Relayer Signing Boundary
        │   • verify sha256(bytes_to_sign) == bound digest before signing
        ▼
  Stellar SDK / Signer
```

## Reproduce the flagship proof

From the repository root with Rust 1.95.0:

```bash
# 1. Synthetic Router -> Pool -> Token entry (pass exit 0, wrong recipient exit 2)
cargo run --locked -- check examples/flagship/router-swap.xdr.b64 --policy examples/flagship/policy.json
cargo run --locked -- check examples/flagship/wrong-recipient.xdr.b64 --policy examples/flagship/policy.json

# 2. Full TransactionEnvelope checks (single-op TxV1, smuggled Payment op exit 2, and 2-op / 3-entry TxFeeBump treasury batch)
cargo run --locked -- check-tx examples/flagship/router-swap-tx.xdr.b64 --policy examples/flagship/policy.json
cargo run --locked -- check-tx examples/flagship/smuggled-payment-tx.xdr.b64 --policy examples/flagship/policy.json
cargo run --locked -- check-tx examples/multi-entry-treasury/valid-feebump-tx.xdr.b64 --policy examples/multi-entry-treasury/policy.json
cargo run --locked -- check-tx examples/multi-entry-treasury/overcap-op1-feebump-tx.xdr.b64 --policy examples/multi-entry-treasury/policy.json

# 3. Real Stellar Testnet RPC simulation fixture (Protocol 30 Native XLM SAC transfer, 1 XLM cap)
cargo run --locked -- check examples/testnet-rpc/xlm-sac-transfer.xdr.b64 --policy examples/testnet-rpc/policy.json

# 4. Exact-byte signing-boundary binding example (Rust + real @stellar/stellar-sdk authorizeEntry harness)
cargo run --locked --example signing_gate
npm --prefix examples/sdk-signing-gate ci
npm --prefix examples/sdk-signing-gate test && npm --prefix examples/sdk-signing-gate run demo

# 5. TypeScript pre-signing adapters with real SDK-backed local tests
npm --prefix adapters ci --ignore-scripts
npm --prefix adapters test
```

Run the complete local verification suite (same commands as CI):

```bash
./scripts/verify-all.sh
```

With Rust 1.95.0 and dependencies installed or cached (`cargo fetch --locked`, and both npm installs above), `CARGO_NET_OFFLINE=true ./scripts/verify-all.sh` runs without network access, keys, or RPC endpoints.

## Use in GitHub Actions

The root composite action ([`action.yml`](action.yml)) wraps `soroban-authscope` (`check`, `check-tx`, `inspect`, `inspect-tx`) for CI regression and release-readiness gates, publishing `status`, `exit-code`, `xdr-sha256`, `findings-count`, and `report-path` outputs:

```yaml
- name: Gate Soroban transaction envelope against treasury policy
  id: auth_gate
  uses: mxrtins04/soroban-authscope@v0.2.0
  with:
    mode: check-tx
    xdr-file: examples/multi-entry-treasury/valid-feebump-tx.xdr.b64
    policy: examples/multi-entry-treasury/policy.json
```

Dependency licensing, crates.io registry pinning, and yanked-crate checks are enforced via [`deny.toml`](deny.toml) (`cargo deny --locked check`).

## Documentation

- [Changelog (`v0.2.0`)](CHANGELOG.md)
- [Clean-clone reviewer verification guide](docs/REVIEWER_VERIFICATION.md)
- [CLI and policy format](docs/CLI_GUIDE.md)
- [Architecture](docs/architecture.md)
- [Protocol 30 Testnet snapshots](docs/TESTNET_PROTOCOL30.md)
- [Verification evidence](docs/EVIDENCE.md)
- [Known limitations](docs/KNOWN_LIMITATIONS.md)
- [Relayer and Smart Account Kit adapters](adapters/README.md)
- [External validation research](docs/EXTERNAL_VALIDATION.md)
- [External technical review brief](docs/EXTERNAL_REVIEW_BRIEF.md)
- [Engineering review & alternatives](docs/REVIEW.md)
- [Contributing](CONTRIBUTING.md)

Licensed under either [Apache 2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT).
