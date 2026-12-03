# Verification evidence

The reviewed commit is `9ffec6de79ca91ef47296f8a8803a51bbcb5432e` in `mxrtins04/soroban-authscope`. The local review also includes documentation and license files that are outside that commit.

## Local verification

On December 3, 2026, the local reviewer script ran on Linux x86-64 with Rust and Cargo 1.95.0. The run started with an empty Cargo target directory and used installed tools and cached dependencies. These settings also applied to the standalone checks:

```bash
export CARGO_NET_OFFLINE=true CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0
export CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=2
./scripts/verify-all.sh
```

| Command | Observed result |
| --- | --- |
| `./scripts/verify-all.sh` | Exit 0. Its formatting and locked Clippy checks passed. Locked all-target tests passed 40 tests and the separate doctest command found zero doctests. The script checked both flagship decisions and required exit 2 for rejection. |
| `cargo fmt --check` | Exit 0. |
| `cargo clippy --all-targets --all-features -- -D warnings` | Exit 0. |
| `cargo test` | Exit 0. 40 passed, zero failed or ignored, and zero doctests. |
| `cargo run --locked -- inspect examples/flagship/router-swap.xdr.b64` | Exit 0, `decoded`. Decoded JSON matched the Stellar CLI result. The reported base64 XDR matched the fixture. |
| `cargo run --locked -- check examples/flagship/router-swap.xdr.b64 --policy examples/flagship/policy.json` | Exit 0, `policy_pass`, empty findings. |
| `cargo run --locked -- check examples/flagship/wrong-recipient.xdr.b64 --policy examples/flagship/policy.json` | Exit 2, `policy_fail`. Argument 1 differs at `route` (`[]`), `pool` (`[0]`), and `transfer` (`[0, 0]`). A repeat produced identical JSON. |

All three JSON reports marked both verification fields `not_checked`. The run produced no `test_snapshots` directory.

SHA-256 digest of the tracked verification inputs:

```text
b2e5a4b7eea20f647ab3ae7409c15f2b5e0df858210d85bddf2691a43813108f
```

Reproduce the digest from the repository root:

```bash
git ls-files -z -- Cargo.toml Cargo.lock rust-toolchain.toml \
    .github/workflows/ci.yml src tests examples scripts/verify-all.sh |
    sort -z | xargs -0 sha256sum | sha256sum
```

Both synthetic fixtures round-tripped byte-for-byte through Stellar CLI 28.1.0 during this review. With that version installed, run from the repository root:

```bash
set -euo pipefail
for fixture in examples/flagship/*.xdr.b64; do
    original=$(cat "$fixture")
    reencoded=$(stellar xdr decode --type SorobanAuthorizationEntry --input single-base64 \
        < "$fixture" | stellar xdr encode --type SorobanAuthorizationEntry)
    test "$original" = "$reencoded"
done
```

## Hosted CI

The GitHub Actions `verify` job passed on December 2, 2026. The run metadata and job log both identify `9ffec6de79ca91ef47296f8a8803a51bbcb5432e`, which matched local HEAD and GitHub `main` at review time. The local documentation and license additions are outside that commit. [GitHub Actions run 46804557153](https://github.com/mxrtins04/soroban-authscope/actions/runs/46804557153)

The [workflow at that commit](../.github/workflows/ci.yml) ran [`./scripts/verify-all.sh`](../scripts/verify-all.sh) on Ubuntu 24.04. The successful job executed:

- `cargo fmt --all -- --check` and `cargo clippy --locked --all-targets -- -D warnings`.
- `cargo test --locked --all-targets` and `cargo test --locked --doc`. The log records 40 passing tests, including the Stellar Asset Contract test, and zero doctests.
- Flagship inspection and both policy cases. The log shows `decoded`, `policy_pass`, and `policy_fail`. The script required exit 2 for the wrong-recipient case.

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
