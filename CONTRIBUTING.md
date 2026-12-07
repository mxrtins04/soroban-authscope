# Contributing

Use Bash, Git, a native Rust build toolchain, and Rust 1.95.0 with `rustfmt` and `clippy`. The repository pins Rust via `rust-toolchain.toml` and Cargo dependencies via `Cargo.lock`. From a clean clone run `./scripts/verify-all.sh`. To prime the dependency cache, run `cargo fetch --locked`. With Rust and dependencies already installed, `CARGO_NET_OFFLINE=true ./scripts/verify-all.sh` runs without network access.

For policy changes, include an authorization entry that is accepted and a nearby entry that fails for the intended rule. Assert the path and exit status. For changes to protocol handling, keep the source of each fixture and prove the encoded data survives inspection without changing variant or value.

## Future engineering areas

| Area | Scope and acceptance expectation |
| --- | --- |
| **Per-operation / multi-policy envelope rules** | Extend `check-tx` so multi-operation or multi-signer envelopes can match distinct policies by `(operation_index, entry_index)` or signer address rather than applying one uniform policy to every entry. |
| **Additional typed `ScVal` constraints** | Support structured constraints on `ScVal::Vec`, `ScVal::Map`, `ScVal::Bytes` prefix/length, and `Option` values without relaxing strict tag matching. |
| **Protocol / XDR compatibility upgrades** | Track upcoming Stellar protocol releases (`stellar-xdr` / `soroban-sdk`), adding live Testnet RPC simulation fixtures covering multi-hop DeFi calls and CAP-71 delegated entries. |
| **TypeScript / WASM & Go integration adapters** | Expose `SigningGate` and `Policy::evaluate` via a minimal `wasm32` package or FFI/CLI adapter for TypeScript wallets (`stellar/smart-account-kit`) and Go relayers. |
| **Relayer & wallet reference examples** | Add a self-contained reference integration showing how a fee-bump relayer or agent wallet verifies `envelope_xdr_sha256` at the signing boundary. |
| **Continuous fuzzing (`cargo-fuzz`)** | Add dedicated `libFuzzer` targets for `decode_entry_base64`, `decode_envelope_base64`, and `Policy::from_json` seeded with the committed flagship and Testnet RPC fixtures. |
| **Structured diagnostic & CI report improvements** | Add deterministic diff-friendly human summaries alongside the versioned JSON schema without weakening fail-closed exit codes. |
