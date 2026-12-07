# Stellar Testnet RPC Simulation Fixture Provenance

`xlm-sac-transfer.xdr.b64` is a real `SorobanAuthorizationEntry` returned by Stellar Testnet's public Soroban RPC `simulateTransaction` endpoint against the official Testnet Native XLM Stellar Asset Contract.

| Field | Observed Value |
| --- | --- |
| **Captured At (UTC)** | `2026-12-07` |
| **RPC Endpoint** | `https://soroban-testnet.stellar.org` |
| **RPC Version** | `30.0.1-6b6ec60c8bde5a93984b6290065d3882d384b25d` |
| **Captive Core** | `stellar-core 30.0.0 (0e49751aa9ddf892302cca02cea7f3f5d97df9f1)` |
| **Protocol Version** | `30` |
| **Latest Ledger** | `6125487` |
| **Contract ID** | `CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC` (Testnet Native XLM SAC) |
| **Function & Args** | `transfer(from=GAS6CUMJJQOUZLUPCMILKT7VGXBCTUC2MDOWVU57N4YFI3RGT7WA453T, to=GBZPLJDVSA4L2NOK7ABGJQDX6NKVHG4P2S5HPRIWETSU74PZEND6XQGF, amount=10000000)` |
| **Transaction Builder** | `stellar 28.1.0` (`--build-only`) simulated via `simulateTransaction` |

## Offline Verification

```bash
cargo run --locked -- inspect examples/testnet-rpc/xlm-sac-transfer.xdr.b64
cargo run --locked -- check examples/testnet-rpc/xlm-sac-transfer.xdr.b64 --policy examples/testnet-rpc/policy.json
```
