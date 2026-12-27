# AuthScope pre-signing adapters

Node.js 22.14+ and Rust 1.95 are required. Build and test from the repository root:

```sh
cargo build --locked
npm --prefix adapters ci --ignore-scripts
npm --prefix adapters test
```

Packages:

- [`@soroban-authscope/core`](core/README.md) runs the trusted local AuthScope checker and binds the decision to canonical base64 XDR bytes.
- [`@soroban-authscope/oz-relayer`](oz-relayer/README.md) gates OpenZeppelin Relayer's sign-only transaction API.
- [`@soroban-authscope/smart-account-kit`](smart-account-kit/README.md) gates Smart Account Kit's single authorization-entry signing boundary.

The tests use OpenZeppelin Relayer SDK 1.11.0 against an isolated HTTP signer and Smart Account Kit 0.11.1's real Ed25519 sign-only helper. Both use local deterministic test keys with no ledger submission. Production relayer infrastructure, passkey hardware and on-chain authorization are outside this harness.

Configure the checker binary, local policy path, signing client and signing context on the trusted application side. The digest binds the exact XDR bytes, and the SDK separately supplies its network-specific signature preimage. Context rule IDs, network selection and caller identity remain application policy inputs. A `policy_pass` decision means the supplied authorization XDR satisfied its declared rules.
