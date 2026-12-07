# Verification evidence

## Current local verification (working tree on top of `ded8d28c0d031ca4d5d0701675a24ac2c47bf07b`)

On December 7, 2026, the upgraded local reviewer script ran offline on Linux x86-64 with `rustc 1.95.0` and `cargo 1.95.0`:

```bash
CARGO_NET_OFFLINE=true ./scripts/verify-all.sh
```

| Check | Observed result |
| --- | --- |
| `cargo fmt --all -- --check` | Exit 0. |
| `cargo clippy --locked --all-targets -- -D warnings` | Exit 0. |
| `cargo test --locked --all-targets` | Exit 0. **53 passed**, 0 failed, 0 ignored across 13 integration test targets (`auth_verification`, `cli_e2e`, `delegates_and_bounds`, `e2e_cli`, `envelope`, `host_capture` [gated], `negative_control`, `policy_adversarial`, `signing_boundary`, `stellar_asset`, `testnet_rpc_fixture`, `xdr_decoder`, `xdr_policy`). |
| `cargo test --locked --doc` | Exit 0 (0 doctests). |
| `cargo test --locked --all-features --all-targets` | Exit 0. **55 passed**, 0 failed, 0 ignored (includes gated `legacy-mock-demo` tests). |
| `cargo run --locked --quiet --example signing_gate` | Exit 0. Approves flagship entry (`entry_xdr_sha256=78d538e6b63ad16822433d94d1f805021f22f7b77105efefc99e8ce7311bd8dd`), verifies exact canonical bytes, and blocks swapped `wrong-recipient` entry with `DigestMismatch`. |
| `inspect` / `check` `examples/flagship/router-swap.xdr.b64` | Exit 0 (`decoded` / `policy_pass`, empty findings). |
| `check` `examples/flagship/wrong-recipient.xdr.b64` | Exit 2 (`policy_fail`, argument 1 mismatch at `[]`, `[0]`, `[0, 0]`). |
| `check` `examples/testnet-rpc/xlm-sac-transfer.xdr.b64` | Exit 0 (`policy_pass` against 1 XLM `arg_bounds` cap). |
| `inspect-tx` / `check-tx` `examples/flagship/router-swap-tx.xdr.b64` | Exit 0 (`decoded` / `policy_pass`, `tx_v1`, `envelope_xdr_sha256=f1681152f7a4843485731b851d620eae6221d80ec55763baa520d08ee5b51026`). |
| `check-tx` `examples/flagship/smuggled-payment-tx.xdr.b64` | Exit 2 (`unexpected_non_soroban_operations`, `non_soroban_operation_indices=[1]`). |
| `printf '!!!' \| check - --policy examples/flagship/policy.json` | Exit 1 (`invalid_or_unsupported_xdr`). |

All JSON reports marked `credential_verification` and `runtime_authorization` as `not_checked`. No `test_snapshots` directory was created.

### Fixture file SHA-256 checksums

```text
5173ed42024229e3b737d0799d74493779588b6d326f927f385dcf3acb64e0fe  examples/flagship/router-swap.xdr.b64
f7d5e1debf88b4083e5c6f5d47a9dcbf002107c002c0eb235be11d543f70b258  examples/flagship/wrong-recipient.xdr.b64
a6ecd55eabe3b7ee3e69c87ea643af3056743c433bcda4ecbb42402303d6ee73  examples/flagship/router-swap-tx.xdr.b64
2f48189f842e26418d0e9342df0d108974c0be630c40427a84d8d1a18a53879c  examples/flagship/smuggled-payment-tx.xdr.b64
8b3de4aa53bd105dfb050d6a4d05258b782474d2f773ac372fe7d85fe3d1c29c  examples/testnet-rpc/xlm-sac-transfer.xdr.b64
```

## Live Testnet RPC provenance

`examples/testnet-rpc/xlm-sac-transfer.xdr.b64` was captured on December 7, 2026 from `https://soroban-testnet.stellar.org` (`30.0.1-6b6ec60c8bde5a93984b6290065d3882d384b25d`, `stellar-core 30.0.0`, Protocol 30, `latestLedger: 6125487`) simulating a 1 XLM (`10000000` stroops) `transfer` against the official Testnet Native XLM Stellar Asset Contract (`CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC`). See [examples/testnet-rpc/PROVENANCE.md](../examples/testnet-rpc/PROVENANCE.md).

## Historical verification & Hosted CI

- **Baseline hosted CI (`9ffec6de79ca91ef47296f8a8803a51bbcb5432e`, Dec 2, 2026):** Passed on Ubuntu 24.04 ([GitHub Actions run 46804557153](https://github.com/mxrtins04/soroban-authscope/actions/runs/46804557153), 40 passing tests on standalone-entry suite).
- **Prior pushed revision (`a6a00c8f24d19c2550fc56cea602e7bd73f7e0cc`, Dec 7, 2026):** Local offline verification passed 44 default / 46 `--all-features` tests (tracked verification input digest `1b3b46fb48e6c8b0ce5d221ac63c1d605f11643cee722294f997361f878336e7`).
- **Current working tree (on top of `ded8d28c0d031ca4d5d0701675a24ac2c47bf07b`):** Local verification only; hosted CI has **not** run on these uncommitted changes yet.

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
