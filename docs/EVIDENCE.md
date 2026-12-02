# Verification evidence

The base revision is `822f4d0cac870d629a72d8299225c3e03fe435bf`. The results below were recorded against the candidate working tree before it was committed. The source-and-fixture digest identifies the files tested.

## Local run

On 2026-12-02, the full reviewer script passed in a disposable local clone with the candidate files overlaid. The clone started with an empty Cargo target directory and used an existing registry cache. The run executed on Fedora 43, Linux x86-64, with Rust and Cargo 1.95.0. The lockfile resolves `stellar-xdr` 28.0.0 and `soroban-sdk` and `soroban-env-host` 29.0.1. The SDK and application share the 28.0.0 XDR types.

```bash
CARGO_NET_OFFLINE=true CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 ./scripts/verify-all.sh
```

| Check executed by the script | Result |
| --- | --- |
| `cargo fmt --all -- --check` | Exit 0. |
| `cargo clippy --locked --all-targets -- -D warnings` | Exit 0. |
| `cargo test --locked --all-targets` | 40 passed, zero failed or ignored. |
| `cargo test --locked --doc` | Exit 0, zero doctests. |
| README inspection and matching-entry checks | Exit 0 for each, with `decoded` and `policy_pass` respectively. |
| README wrong-recipient check | Exit 2 with `policy_fail`. The `route`, `pool`, and `transfer` findings identify the substituted argument. |

The script exited 0 and created no `test_snapshots` directory. The local run reused downloaded dependencies and the installed compiler. A new machine still needs to fetch them. The runtime test and all inspection and policy checks ran without network use.

The source-and-fixture digest for this run is `b2e5a4b7eea20f647ab3ae7409c15f2b5e0df858210d85bddf2691a43813108f`. From the local checkout or a commit containing the candidate, reproduce it with:

```bash
git ls-files -co --exclude-standard -z -- Cargo.toml Cargo.lock rust-toolchain.toml \
    .github/workflows/ci.yml src tests examples scripts/verify-all.sh |
    sort -zu | xargs -0 sha256sum | sha256sum
```

## What each result establishes

| Evidence | Observation and boundary |
| --- | --- |
| Structural inspection | Both synthetic fixtures round-tripped byte-for-byte through Stellar CLI 28.1.0. Rust tests additionally check sampled nested XDR values, integer widths, byte strings, non-UTF-8 data, and credential variants. |
| Policy evaluation | Replacing the recipient rejects the same-shaped entry. Changing the expected recipient in the policy reverses both decisions. Separate controls cover unknown and blocked calls, argument types and lengths, missing children, excessive nesting, and malformed input. |
| Native Soroban execution | The SDK's built-in Stellar Asset Contract ran with `Env::set_auths` and a host-supplied source account. With the original entry, a recipient substitution failed with a host authorization diagnostic and left the balance unchanged. The expected transfer succeeded. The host also accepted the substituted recipient when given an entry matching that recipient. AuthScope rejected that same altered entry under the original application policy. |
| Mocked execution | `host-capture` recorded the fixed router and vault calls using `mock_all_auths()`. The capture shows the shape of recorded requests under test. |
| Cryptography | Both flagship entries carry a void signature. The Stellar Asset Contract test supplies the source account directly to the host. Neither experiment verifies address signatures or transaction envelope signatures. |
| External use | The official Stellar CLI and bundled asset contract were exercised. There was no live RPC, network deployment, third-party contract integration, or wallet/relayer adoption check. |

### Reproduce the Stellar CLI round trip

The fixtures were assembled deterministically using the official authorization-entry layout with fixed synthetic IDs. The negative fixture changes the recipient at every level and keeps the rest of the structure. With Stellar CLI 28.1.0 installed, run from the repository root:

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

The GitHub API query below returned `[]` for the baseline. [The local workflow](../.github/workflows/ci.yml) runs the reviewer script on the checked-out revision. The candidate had no hosted result at the time of this run.

```bash
gh run list --repo mxrtins04/soroban-authscope \
  --commit 822f4d0cac870d629a72d8299225c3e03fe435bf \
  --limit 10 --json databaseId,headSha,conclusion,workflowName
```

See [the engineering review](REVIEW.md) for the baseline audit, alternatives, and remaining review risks.
