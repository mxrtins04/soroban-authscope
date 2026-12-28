# Verification evidence

## Current local verification (working tree on top of `949ca4fcc856ba6f96673e001ad19e71dfc4bf76`)

On December 7, 2026, the full local reviewer script ran offline on Linux x86-64 with `rustc 1.95.0`, `cargo 1.95.0`, `node v22.23.5`, and `@stellar/stellar-sdk@17.5.0`:

```bash
CARGO_NET_OFFLINE=true ./scripts/verify-all.sh
```

| Check | Observed result |
| --- | --- |
| `cargo fmt --all -- --check` | Exit 0. |
| `cargo clippy --locked --all-targets -- -D warnings` | Exit 0. |
| `cargo test --locked --all-targets` | Exit 0. **57 passed**, 0 failed, 0 ignored across 16 test targets (adds `multi_entry_treasury_test` alongside `protocol_compat_test`, `relayer_signer_adapter_test`, `signing_boundary_test`, `policy_adversarial_test`, `envelope_test`, `delegates_and_bounds_test`, `testnet_rpc_fixture_test`, `stellar_asset_test`). |
| `cargo test --locked --doc` | Exit 0 (0 doctests). |
| `cargo test --locked --all-features --all-targets` | Exit 0. **59 passed**, 0 failed, 0 ignored (includes gated `legacy-mock-demo` tests). |
| `cargo run --locked --quiet --example signing_gate` | Exit 0. Approves flagship entry (`entry_xdr_sha256=78d538e6b63ad16822433d94d1f805021f22f7b77105efefc99e8ce7311bd8dd`), verifies exact canonical bytes, and blocks swapped `wrong-recipient` entry with `DigestMismatch`. |
| `inspect` / `check` `examples/flagship/router-swap.xdr.b64` | Exit 0 (`decoded` / `policy_pass`, empty findings). |
| `check` `examples/flagship/wrong-recipient.xdr.b64` | Exit 2 (`policy_fail`, argument 1 mismatch at `[]`, `[0]`, `[0, 0]`). |
| `check` `examples/testnet-rpc/xlm-sac-transfer.xdr.b64` | Exit 0 (`policy_pass` against 1 XLM `arg_bounds` cap). |
| `inspect-tx` / `check-tx` `examples/flagship/router-swap-tx.xdr.b64` | Exit 0 (`decoded` / `policy_pass`, `tx_v1`, `envelope_xdr_sha256=f1681152f7a4843485731b851d620eae6221d80ec55763baa520d08ee5b51026`). |
| `check-tx` `examples/flagship/smuggled-payment-tx.xdr.b64` | Exit 2 (`unexpected_non_soroban_operations`, `non_soroban_operation_indices=[1]`). |
| `inspect-tx` / `check-tx` `examples/multi-entry-treasury/valid-feebump-tx.xdr.b64` | Exit 0 (`tx_fee_bump`, 2 ops, 3 entries `(0,0)`, `(0,1)`, `(1,0)`, `policy_pass`, `envelope_xdr_sha256=feb2ef2a74565284e49e105d769d60d22994b0499409c790d7f7a5160bc2ee34`). |
| `check-tx` `examples/multi-entry-treasury/overcap-op1-feebump-tx.xdr.b64` | Exit 2 (`policy_fail`: `(0,0)` & `(0,1)` pass; `(1,0)` fails `root_amount_cap_500_usdc` with `5000000001 > 5000000000`). |
| `printf '!!!' \| check - --policy examples/flagship/policy.json` | Exit 1 (`invalid_or_unsupported_xdr`). |
| `npm --prefix examples/sdk-signing-gate test` | Exit 0. **4 passed, 0 failed**: real `@stellar/stellar-sdk@17.5.0` `authorizeEntry()` invoked (`signCallCount === 1`) on valid standalone entry and valid multi-entry `TxFeeBump` slot `(1,0)` using immutable isolated XDR reconstruction; blocked (`signCallCount === 0`) on changed recipient, swapped entry (`DIGEST_MISMATCH`), altered invocation tree, `+1 stroop` over-cap Testnet XLM SAC entry, `CreateContractV2HostFn`, over-cap `TxFeeBump`, mutated parent envelope (`ENVELOPE_DIGEST_MISMATCH`), and missing `(op, entry)` slot. |
| `npm --prefix examples/sdk-signing-gate run demo` | Exit 0 (`[PASS]` + `[BLOCKED] DIGEST_MISMATCH`). |

All JSON reports marked `credential_verification` and `runtime_authorization` as `not_checked`. No `test_snapshots` directory was created.

### Fixture file SHA-256 checksums

```text
5173ed42024229e3b737d0799d74493779588b6d326f927f385dcf3acb64e0fe  examples/flagship/router-swap.xdr.b64
f7d5e1debf88b4083e5c6f5d47a9dcbf002107c002c0eb235be11d543f70b258  examples/flagship/wrong-recipient.xdr.b64
a6ecd55eabe3b7ee3e69c87ea643af3056743c433bcda4ecbb42402303d6ee73  examples/flagship/router-swap-tx.xdr.b64
2f48189f842e26418d0e9342df0d108974c0be630c40427a84d8d1a18a53879c  examples/flagship/smuggled-payment-tx.xdr.b64
8b3de4aa53bd105dfb050d6a4d05258b782474d2f773ac372fe7d85fe3d1c29c  examples/testnet-rpc/xlm-sac-transfer.xdr.b64
380f13a6e0981856e7e3ec2a07245fcd436b07cc0c3280b408ebfc557bc7665d  examples/multi-entry-treasury/valid-feebump-tx.xdr.b64
77e7c4a80669ecc1548e8562037421d2e895c9d01ed095f3d4a6df916f916b38  examples/multi-entry-treasury/overcap-op1-feebump-tx.xdr.b64
```

## Live Testnet RPC provenance

`examples/testnet-rpc/xlm-sac-transfer.xdr.b64` was captured on December 7, 2026 from `https://soroban-testnet.stellar.org` (`30.0.1-6b6ec60c8bde5a93984b6290065d3882d384b25d`, `stellar-core 30.0.0`, Protocol 30, `latestLedger: 6125487`) simulating a 1 XLM (`10000000` stroops) `transfer` against the official Testnet Native XLM Stellar Asset Contract (`CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC`). See [examples/testnet-rpc/PROVENANCE.md](../examples/testnet-rpc/PROVENANCE.md).

A subsequent compact Protocol 30 capture of three successful compiled contract transactions and an unsigned CAP-0084 simulation is documented in [TESTNET_PROTOCOL30.md](TESTNET_PROTOCOL30.md). Its replay and property tests run offline in the Rust suite.

## Historical verification & Hosted CI

- **Baseline hosted CI (`9ffec6de79ca91ef47296f8a8803a51bbcb5432e`, Dec 2, 2026):** Passed on Ubuntu 24.04 ([GitHub Actions run 46804557153](https://github.com/mxrtins04/soroban-authscope/actions/runs/46804557153), 40 passing tests on the earlier standalone-entry suite).
- **Prior pushed revision (`a6a00c8f24d19c2550fc56cea602e7bd73f7e0cc`, Dec 7, 2026):** Local offline verification passed 44 default / 46 `--all-features` tests (tracked verification input digest `1b3b46fb48e6c8b0ce5d221ac63c1d605f11643cee722294f997361f878336e7`).
- **Prior pushed revision (`ac3887d79c0fe61c43e6cca6fa38d09dec52a261`, Dec 7, 2026):** Local offline verification passed 53 default / 55 `--all-features` tests.
- **Prior pushed revision (`949ca4fcc856ba6f96673e001ad19e71dfc4bf76`, Dec 7, 2026):** Local offline verification passed 56 default / 58 `--all-features` Rust tests + 3 `@stellar/stellar-sdk@17.5.0` signing-gate tests.
- **Current working tree (on top of `949ca4fcc856ba6f96673e001ad19e71dfc4bf76`):** Local verification only; hosted CI has **not** run on these uncommitted changes yet.

## What the checks establish

| Check | Evidence and scope |
| --- | --- |
| Structural inspection (`inspect`, `inspect-tx`) | `decoded` means `stellar-xdr 30.0.0` parsed the supplied bytes within resource limits (`256 KiB`, depth `64`) and emitted canonical XDR plus SHA-256 digests (`entry_xdr_sha256` / `envelope_xdr_sha256`). |
| Policy evaluation (`check`, `check-tx`) | `policy_pass` (exit `0`) means every configured rule held across the entry or extracted `TransactionEnvelope` auth set (`Tx` v1 / `TxFeeBump`); `policy_fail` (exit `2`) identifies failing rules by ID and invocation path; unsupported/malformed inputs exit `1`. |
| Signing-boundary integration (`examples/sdk-signing-gate`) | Proves `@stellar/stellar-sdk@17.5.0` `authorizeEntry()` runs only after `policy_pass` and exact canonical XDR SHA-256 verification, and is called 0 times on all tested failure/swap/mutation paths. |
| Protocol 30 compatibility (`tests/protocol_compat_test.rs`) | Covers CAP-71 `AddressV2` / `AddressWithDelegates`, unsupported address variants, and CAP-0084 muxed invocation targets (see `tests/cap84_muxed_test.rs` and `tests/proptest_authorization.rs`). The muxed target requires an explicit base-contract and mux-ID policy rule. |
| Native Stellar host validation (`tests/stellar_asset_test.rs`) | Exercises the `soroban-sdk 30.1.0` host's built-in Stellar Asset Contract with `Env::set_auths` independently of offline policy evaluation. |
| Cryptographic & runtime non-claims | AuthScope performs no signature verification and establishes no Soroban runtime authorization; `credential_verification` and `runtime_authorization` are always `not_checked`. See [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md). |
