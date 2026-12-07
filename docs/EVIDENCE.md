# Verification evidence

The reviewed commit is `a6a00c8f24d19c2550fc56cea602e7bd73f7e0cc` in `mxrtins04/soroban-authscope`.

## Local verification

On December 7, 2026, the local reviewer script ran on Linux x86-64 with Rust and Cargo 1.95.0 (`CARGO_NET_OFFLINE=true`):

```bash
CARGO_NET_OFFLINE=true ./scripts/verify-all.sh
CARGO_NET_OFFLINE=true cargo test --locked --all-features --all-targets
```

| Command | Observed result |
| --- | --- |
| `CARGO_NET_OFFLINE=true ./scripts/verify-all.sh` | Exit 0. Formatting (`cargo fmt --all -- --check`) and locked Clippy (`-D warnings`) passed. Locked all-target tests passed 44 tests across 11 test targets (zero failed/ignored, zero doctests). Checked flagship `inspect` (`decoded`), `router-swap` (`policy_pass`, exit 0), Testnet RPC `xlm-sac-transfer` (`policy_pass`, exit 0), and `wrong-recipient` (`policy_fail`, exit 2). |
| `CARGO_NET_OFFLINE=true cargo test --locked --all-features --all-targets` | Exit 0. 46 passed (including the gated `legacy-mock-demo` tests), zero failed or ignored. |
| `cargo run --locked -- inspect examples/flagship/router-swap.xdr.b64` | Exit 0, `decoded`. Emits `entry_xdr_sha256` and round-tripped `entry_xdr_base64`. |
| `cargo run --locked -- check examples/flagship/router-swap.xdr.b64 --policy examples/flagship/policy.json` | Exit 0, `policy_pass`, empty findings, `entry_xdr_sha256` bound to canonical XDR bytes. |
| `cargo run --locked -- check examples/flagship/wrong-recipient.xdr.b64 --policy examples/flagship/policy.json` | Exit 2, `policy_fail`. Argument 1 differs at `route` (`[]`), `pool` (`[0]`), and `transfer` (`[0, 0]`). |
| `cargo run --locked -- check examples/testnet-rpc/xlm-sac-transfer.xdr.b64 --policy examples/testnet-rpc/policy.json` | Exit 0, `policy_pass`. Evaluates a real Stellar Testnet RPC `simulateTransaction` entry (Protocol 30, ledger `6125487`, Native XLM SAC `CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC`) against a 1 XLM (`10000000` stroops) `arg_bounds` spend cap. |

All JSON reports marked both verification fields `not_checked`. The run produced no `test_snapshots` directory.

SHA-256 digest of the tracked verification inputs:

```text
1b3b46fb48e6c8b0ce5d221ac63c1d605f11643cee722294f997361f878336e7
```

Reproduce the digest from the repository root:

```bash
git ls-files -z -- Cargo.toml Cargo.lock rust-toolchain.toml \
    .github/workflows/ci.yml src tests examples scripts/verify-all.sh |
    sort -z | xargs -0 sha256sum | sha256sum
```

## Live Testnet RPC provenance

`examples/testnet-rpc/xlm-sac-transfer.xdr.b64` was captured on December 7, 2026 from `https://soroban-testnet.stellar.org` (`30.0.1-6b6ec60c8bde5a93984b6290065d3882d384b25d`, `stellar-core 30.0.0`, Protocol 30, `latestLedger: 6125487`) simulating a 1 XLM (`10000000` stroops) `transfer` against the official Testnet Native XLM Stellar Asset Contract (`CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC`). See [examples/testnet-rpc/PROVENANCE.md](../examples/testnet-rpc/PROVENANCE.md).

## Hosted CI

Prior baseline CI passed on December 2, 2026 at `9ffec6de79ca91ef47296f8a8803a51bbcb5432e` ([GitHub Actions run 46804557153](https://github.com/mxrtins04/soroban-authscope/actions/runs/46804557153)). Commit `a6a00c8f24d19c2550fc56cea602e7bd73f7e0cc` has been pushed to `main` to trigger the [verify workflow](../.github/workflows/ci.yml) on Ubuntu 24.04.

## What the checks establish

| Check | Evidence and scope |
| --- | --- |
| Structural inspection | `decoded` means the pinned Stellar XDR reader parsed the supplied bytes as one typed authorization entry within its limits. Inspection outputs the typed entry and its re-encoded base64 XDR. Round-trip tests cover sampled nested values, integer widths, non-UTF-8 bytes, and address credential arms. |
| Policy evaluation | `policy_pass` means every configured rule held for the entry. `policy_fail` means at least one rule failed. The wrong-recipient fixture changes only the recipient at each of the three calls. Updating the expected recipient in the policy reverses both decisions in the tests. |
| Cryptographic credentials | AuthScope performs no signature or cryptographic credential verification and does not invoke `__check_auth`. The flagship fixtures have void signatures. Comparing the declared credential kind and address checks fields in the entry. |
| Runtime authorization | The offline result establishes no runtime authorization, transaction validity, or completeness of the transaction's authorization set. The JSON fields `credential_verification` and `runtime_authorization` are both `not_checked`. |

## Stellar host validation

The native Stellar software development kit (SDK) test supplies the source account to the host and installs the decoded entry with `Env::set_auths`. The built-in Stellar Asset Contract rejects a transfer to a different recipient, emits an authorization diagnostic, and leaves that recipient's balance at zero.

The original recipient receives 50 with the original entry. The other recipient receives 50 when the host is given an entry matching that recipient. AuthScope rejects that altered entry under the original policy. The test exercises host authorization matching for the built-in contract with a supplied source account. Production signature verification, live network execution, and execution of the synthetic Router → Pool → Token tree remain unverified.

The separate `host-capture` demo records fixed router and vault requests under `mock_all_auths()`. Its legacy trace omits arguments and credentials.

## Known limitations

The CLI takes a single standalone base64 entry. Transaction envelopes and full RPC simulation responses require entry extraction. Policy evaluation rejects contract creation, delegated credentials, credential addresses other than account or contract, non-contract invocation targets, and unsupported function symbols. The pinned XDR schema, byte budget, and reader depth bound inspection. There is no live RPC, deployed integration, or external adoption evidence. See [Known limitations](KNOWN_LIMITATIONS.md) for details.
