# Soroban AuthScope

AuthScope is an offline Soroban authorization policy checker for wallet and relayer engineers. Use it before signing to check whether an entry supplied by an upstream component requests the calls and arguments your application expects. Contract teams can run the same check in continuous integration (CI).

The command line accepts one standalone `SorobanAuthorizationEntry` in base64 XDR, Stellar's wire format. Read it from a file or standard input. A policy can allow or deny contracts and contract/function pairs, match the declared credential kind and address, and cap invocation depth. It can also require calls at exact paths with typed arguments and child counts. The JSON report gives the decision and identifies failed rules by ID and invocation path.

AuthScope checks application policy only. It performs no cryptographic credential or signature verification. An offline policy decision establishes no Soroban runtime authorization. Both report fields are always `not_checked`.

## Try it

From the repository root with Rust 1.95.0, run:

```bash
cargo run --locked -- check examples/flagship/router-swap.xdr.b64 --policy examples/flagship/policy.json
cargo run --locked -- check examples/flagship/wrong-recipient.xdr.b64 --policy examples/flagship/policy.json
```

The unsigned fixtures encode a synthetic Router → Pool → Token invocation tree in Stellar XDR. The first command returns `policy_pass` (exit 0). The second returns `policy_fail` (exit 2), including a `transfer` finding at path `[0, 0]` for the changed recipient. Input and evaluation errors exit 1.

Use `cargo run --locked -- inspect examples/flagship/router-swap.xdr.b64` to see the decoded entry and its base64 XDR. A policy pass covers the supplied entry only. Before signing, the caller still has to check the transaction and its full authorization set.

Run the same checks as CI with `./scripts/verify-all.sh`. Installing the pinned toolchain and fetching dependencies can require network access on the first run. The suite needs no network endpoint, account credentials, or keys.

- [CLI and policy format](docs/CLI_GUIDE.md)
- [Architecture](docs/architecture.md)
- [Evidence](docs/EVIDENCE.md)
- [Known limitations](docs/KNOWN_LIMITATIONS.md)
- [Contributing](CONTRIBUTING.md)

Licensed under either [Apache 2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT).
