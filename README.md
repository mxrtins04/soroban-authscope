# Soroban AuthScope

AuthScope checks one Soroban authorization entry against rules you supply. Wallet and relayer engineers can use it before signing. Contract teams can run the same check in continuous integration (CI).

A relayer can pin the router, pool, and token calls it expects. If the transfer names a different recipient, AuthScope reports the failed rule and the path to that call. The check runs offline and returns JSON.

## Try it

From the repository root with Rust 1.95.0, run:

```bash
cargo run --locked -- inspect examples/flagship/router-swap.xdr.b64
cargo run --locked -- check examples/flagship/router-swap.xdr.b64 --policy examples/flagship/policy.json
cargo run --locked -- check examples/flagship/wrong-recipient.xdr.b64 --policy examples/flagship/policy.json
```

The first command prints the decoded entry and its Stellar wire encoding (base64 XDR). The second returns `policy_pass` (exit 0). The third returns `policy_fail` (exit 2) and identifies the `transfer` rule at depth two. Input and evaluation errors exit 1. The unsigned fixtures describe a synthetic router-to-pool-to-token path.

**A policy pass means the supplied entry satisfied the configured rules.** Every XDR report marks credential verification and runtime authorization `not_checked`. The caller must check the rest of the transaction and all other authorization entries before signing.

Run the same checks as CI with `./scripts/verify-all.sh`. Installing the pinned toolchain and fetching dependencies can require network access on the first run. The suite needs no network endpoint, account credentials, or keys.

- [CLI and policy format](docs/CLI_GUIDE.md)
- [Architecture](docs/architecture.md)
- [Evidence](docs/EVIDENCE.md)
- [Known limitations](docs/KNOWN_LIMITATIONS.md)
- [Contributing](CONTRIBUTING.md)

Declared license choice is Apache-2.0 or MIT.
