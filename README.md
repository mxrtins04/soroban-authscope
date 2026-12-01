# soroban-authscope

Real Stellar XDR `SorobanAuthorizationEntry` Decoder and Live Soroban Host Authorization Tree Verifier.

## Overview

Soroban's authorization framework delegates permission across nested cross-contract calls (`Router -> Pool -> Token`). Auditing these invocation trees prevents confused-deputy attacks, unintended wildcard scopes, and unbounded sub-invocation depth.

`soroban-authscope` decodes real `SorobanAuthorizationEntry` base64 XDR (via `stellar-xdr 28`) and captures real multi-contract `env.auths()` trees (via `soroban-sdk 29.0.1`) directly from its runnable CLI:

- **Base64 XDR Authorization Decoder (`xdr`)**: Decodes `SorobanAuthorizationEntry` XDR (inline or from file), renders the invocation tree, and verifies strict authorization and `--max-depth` policies.
- **Live Soroban Host Capture (`host-capture`)**: Executes a real multi-contract `DemoRouter -> DemoInnerVault` invocation inside `soroban_sdk::Env`, extracts `env.auths()`, and audits the captured nested authorization tree.
- **JSON Trace Verification**: Audits exported JSON authorization traces with `text`, `markdown`, `json`, and `sarif` (v2.1.0) report outputs.

See [docs/XDR_AND_HOST_CAPTURE.md](docs/XDR_AND_HOST_CAPTURE.md) for details on the XDR and host capture workflow.

## Build & Run

Requires Rust 1.85+.

```bash
# Decode and verify a base64 SorobanAuthorizationEntry XDR string or file
cargo run -- xdr <base64-or-file> --max-depth 2 --format markdown

# Execute a live multi-contract Soroban host capture (DemoRouter -> DemoInnerVault)
cargo run -- host-capture --max-depth 2 --format text

# Enforce function denylist or allowlist policies and export SARIF v2.1.0 to file
cargo run -- host-capture --deny-function deposit --format sarif --out authscope.sarif.json
cargo run -- host-capture --allow-function route_deposit --allow-function deposit --format json

# Analyze a JSON authorization trace and emit SARIF v2.1.0
cargo run -- examples/fixtures/sample_trace.json --format sarif
```

## Verification

Run the single-command reviewer verification script (unit tests, XDR decoding, live Soroban host capture, and policy checks):

```bash
./scripts/verify-all.sh
```

Or run Cargo directly:

```bash
cargo test
```

## License

Apache-2.0 OR MIT
