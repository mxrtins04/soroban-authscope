# Multi-Entry `TxFeeBump` Treasury Batch Payout Scenario (Synthetic)

> **Fixture type:** Synthetic application scenario encoded with `stellar 28.1.0` (`xdr encode --type TransactionEnvelope`). This is **not** a live Testnet RPC capture (for live Testnet RPC evidence, see [examples/testnet-rpc/PROVENANCE.md](../testnet-rpc/PROVENANCE.md)).

## Scenario

A Soroban treasury relayer sponsors a fee-bump batch payout (`TxFeeBump` wrapping a `Tx` v1) containing **2 `InvokeHostFunction` operations** and **3 `SorobanAuthorizationEntry` items** with distinct invocation trees:

| Slot `(op, entry)` | Root Call | Sub-Invocation | Valid Amount | Over-Cap Fixture |
| --- | --- | --- | --- | --- |
| `(0, 0)` | `treasury_vault::execute_payout` | `usdc_token::transfer` (depth 1) | `2500000000` (250 USDC) | `2500000000` (PASS) |
| `(0, 1)` | `fee_collector::collect_fee` | none (depth 0) | `50000000` (5 USDC) | `50000000` (PASS) |
| `(1, 0)` | `treasury_vault::execute_payout` | `usdc_token::transfer` (depth 1) | `1000000000` (100 USDC) | `5000000001` (**FAIL**: exceeds 500 USDC cap) |

## Reproduce

```bash
# Inspect all 3 extracted entries and canonical envelope/entry SHA-256 digests
cargo run --locked -- inspect-tx examples/multi-entry-treasury/valid-feebump-tx.xdr.b64

# Valid 2-op / 3-entry TxFeeBump passes policy (exit 0)
cargo run --locked -- check-tx examples/multi-entry-treasury/valid-feebump-tx.xdr.b64 \
    --policy examples/multi-entry-treasury/policy.json

# Over-cap entry at (op=1, entry=0) fails policy (exit 2) while (0,0) and (0,1) pass
cargo run --locked -- check-tx examples/multi-entry-treasury/overcap-op1-feebump-tx.xdr.b64 \
    --policy examples/multi-entry-treasury/policy.json
```
