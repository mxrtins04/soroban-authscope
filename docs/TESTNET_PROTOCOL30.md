# Protocol 30 Testnet authorization snapshots

The compact capture in `tests/fixtures/testnet-protocol30/capture.json` records
public Testnet RPC responses collected at 2026-12-28 02:30 UTC. Its ledger header
XDR pins protocol 30 and the ledger hashes. The capture contains three successful
contract invocation receipts at ledger 6480226 and an unsigned CAP-0084 simulation
at ledger 6480268.

| Transaction hash | Root invocation | Authorization |
| --- | --- | --- |
| `25888a60134cac78237cc9a010e5805fbaa0780ec885251df47516dd9edd01bf` | `submit`, one child | Source account |
| `a5f5c3a82698b35540b238b365e92bec228ed234ee294416eed98e096b3350be` | `open_station` | AddressV2 |
| `e6d7aceb94b372fbfda2e5af162752fbdf235822b3bd093ea60f8b6dcf3cf651` | `open`, one child | AddressV2 |

The capture script queried each root contract's instance, downloaded its public
WASM by code hash, verified SHA-256 and decoded `contractenvmetav0` as released
Protocol 30. Instance observation and last-modified ledger numbers are retained
alongside the hash and environment metadata. The `open` instance was last modified
after the recorded transaction, so its code observation describes the capture-time
instance. The other two instance records were last modified at or before the
receipt ledger. WASM binaries and full RPC ledger metadata are omitted from the
compact fixture.

For the successful public transactions, the fixture retains the original entry
SHA-256, invocation tree, credential identity, nonce and expiry. Address signatures
are replaced with `ScVal::Void`; each sanitized entry has its own canonical digest.
The original signed transaction envelopes and signatures are excluded. Source-account
entries already contain no credential signature and match their original entry digest.

The separate simulation builds an unsigned native XLM SAC `transfer` of one stroop
to a `W...` recipient with mux ID `18446744073709551615`. The RPC was asked to
record authorization with upgraded credentials; it returned an unsigned AddressV2
entry. The unsigned request envelope, returned authorization and return value are
retained exactly. The simulation used public accounts from earlier fixture captures.
No transaction was signed or submitted by the capture procedure.

## Verify offline

```sh
cargo test --locked --test testnet_protocol30_test
cargo test --locked --test proptest_authorization
```

The receipt replay verifies ledger-header hashes, protocol metadata, canonical
entry hashes, signature removal, exact invocation and credential policies, and
rejection of root/child substitutions. The simulation test checks the exact
unsigned invocation, full-width muxed recipient and signing digest; changing the
routing ID fails the policy and byte-binding checks. Generated cases exercise
arbitrary mux IDs and numeric boundaries, nested delegate substitution, truncated
and extended XDR, and fee-bump envelope digest binding. Fixture data is checked
against the 200 KiB budget.

## Capture fresh public observations

Install the adapter workspace dependencies with `npm --prefix adapters ci --ignore-scripts`.
The capture utility accepts a funded Testnet sender, a distinct existing Testnet
source account, a plain recipient contract ID and recent successful transaction
hashes with compiled Protocol 30 root contracts:

```sh
node adapters/scripts/capture-testnet-auth.mjs \
  GAS6CUMJJQOUZLUPCMILKT7VGXBCTUC2MDOWVU57N4YFI3RGT7WA453T \
  GAZVISCPFN5C7FIXKMONAPGXWTVCM5K3MZ2QIISGMY2NFKLCGFJ3QWDH \
  CCYOZJCOPG34LLQQ7N24YXBM7LL62R7ONMZ3G6WZAAYPB5OYKOMJRN63 \
  25888a60134cac78237cc9a010e5805fbaa0780ec885251df47516dd9edd01bf \
  a5f5c3a82698b35540b238b365e92bec228ed234ee294416eed98e096b3350be \
  e6d7aceb94b372fbfda2e5af162752fbdf235822b3bd093ea60f8b6dcf3cf651 \
  > /tmp/authscope-testnet-capture.json
```

RPC history retention, Testnet resets and account balances can prevent a later
capture. Use fresh public receipts in that case. The checked-in snapshot supports
replay without network access. Policy evaluation of recorded authorization data
checks the declared policy and canonical byte binding; credential validity and
runtime authorization remain separate concerns.
