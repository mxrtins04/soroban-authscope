# Soroban AuthScope

AuthScope is an offline Soroban authorization policy checker for wallet and relayer engineers. Use it before signing to check whether an entry supplied by an upstream component requests the calls and arguments your application expects. Contract teams can run the same check in continuous integration (CI).

The command line accepts either a standalone `SorobanAuthorizationEntry` (`inspect` / `check`) or a full Stellar `TransactionEnvelope` (`inspect-tx` / `check-tx`, supporting `Tx` v1 and `TxFeeBump`) in base64 XDR, from a file or standard input. A policy can allow or deny contracts and contract/function pairs, match the declared credential kind, address, and CAP-71 delegate tree, cap invocation depth, enforce inclusive numeric bounds (`arg_bounds`) on typed `ScVal` arguments, and require calls at exact paths with typed arguments and child counts. Every JSON report includes canonical XDR SHA-256 digests (`entry_xdr_sha256` / `envelope_xdr_sha256`) so signers can bind decisions to the exact checked bytes.

AuthScope checks application policy only. It performs no cryptographic credential or signature verification. An offline policy decision establishes no Soroban runtime authorization. Both report fields are always `not_checked`.

## Try it

From the repository root with Rust 1.95.0, run:

```bash
cargo run --locked -- check examples/flagship/router-swap.xdr.b64 --policy examples/flagship/policy.json
cargo run --locked -- check examples/flagship/wrong-recipient.xdr.b64 --policy examples/flagship/policy.json
cargo run --locked -- check examples/testnet-rpc/xlm-sac-transfer.xdr.b64 --policy examples/testnet-rpc/policy.json
```

The first two commands evaluate synthetic Router → Pool → Token XDR fixtures (`policy_pass` exit 0 vs `policy_fail` exit 2 at `[0, 0]`). The third evaluates a real `SorobanAuthorizationEntry` captured from Stellar Testnet RPC (`simulateTransaction` against the Testnet Native XLM Stellar Asset Contract, see [examples/testnet-rpc/PROVENANCE.md](examples/testnet-rpc/PROVENANCE.md)) against a 1 XLM spend-cap policy. Input and evaluation errors exit 1.

Use `cargo run --locked -- inspect examples/flagship/router-swap.xdr.b64` or `inspect-tx <envelope.xdr.b64>` to see decoded entries and their canonical XDR SHA-256 digests.

Run the same checks as CI with `./scripts/verify-all.sh`. Installing the pinned toolchain and fetching dependencies can require network access on the first run. The suite needs no network endpoint, account credentials, or keys.

- [CLI and policy format](docs/CLI_GUIDE.md)
- [Architecture](docs/architecture.md)
- [Evidence](docs/EVIDENCE.md)
- [Known limitations](docs/KNOWN_LIMITATIONS.md)
- [Contributing](CONTRIBUTING.md)

Licensed under either [Apache 2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT).
