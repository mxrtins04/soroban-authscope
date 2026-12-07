# External Validation Research

This document records architectural compatibility research against independent public Stellar/Soroban wallet, relayer, and agent-signing repositories.

> **Disclosure:** None of the projects below currently use or endorse Soroban AuthScope. No external PRs, issues, or maintainer outreach were sent during this investigation. External adoption remains **unclaimed**.

## Targets investigated

### 1. OpenZeppelin Relayer + Channels Plugin (`OpenZeppelin/relayer`, `OpenZeppelin/relayer-plugin-channels`)

- **Stack:** Rust.
- **Where authorization data is received:** Accepts Soroban invocation requests (raw XDR or high-level function parameters + `SorobanAuthorizationEntry` payloads), simulates via Soroban RPC, assigns a channel account from a managed pool, signs the inner transaction, and wraps it in a `FeeBumpTransactionEnvelope` signed by the fund account.
- **Pre-signing policy-gate fit:** **Strongest natural fit.** Because OpenZeppelin Relayer is written in Rust and produces `Tx` v1 and `TxFeeBump` envelopes, AuthScope's `SigningGate::evaluate_envelope_base64` (which unwraps `TxFeeBump` and rejects smuggled classic operations) can sit directly before the channel/fund signer backend without changing the channel-account pool architecture.
- **Smallest useful integration experiment:** Add an optional pre-signing policy middleware hook in a local fork/branch of the Stellar relayer pipeline that runs `SigningGate::evaluate_envelope_base64` against an operator-supplied `policy.json` (allowlisted contracts + `arg_bounds` spend caps) and verifies `envelope_xdr_sha256` immediately before invoking the signer backend.
- **Permission / status:** Upstream integration requires maintainer discussion and design alignment; not initiated.

### 2. Stellar Smart Account Kit (`stellar/smart-account-kit`)

- **Stack:** TypeScript / JavaScript SDK (paired with `OpenZeppelin/stellar-contracts`).
- **Where authorization data is received:** Exposes both high-level `executeAndSubmit()` and low-level `signAuthEntry(entry, signer, options)` for split workflows where an unsigned `SorobanAuthorizationEntry` is passed to an Ed25519 or passkey signer before relayer submission.
- **Pre-signing policy-gate fit:** **Good conceptual fit, higher runtime friction.** Calling a policy gate right before `signAuthEntry(entry, ...)` aligns cleanly with split client/relayer signing, but integrating a Rust CLI or library into a TypeScript browser/Node SDK requires either a `wasm32` build or a Node subprocess adapter.
- **Smallest useful integration experiment:** Package `soroban-authscope`'s `XdrAuthDecoder` + `Policy::evaluate` as a thin `wasm-bindgen` or Node-side CLI wrapper invoked prior to `signAuthEntry` on a real Testnet smart-account simulation payload.
- **Permission / status:** Research only; external adoption unclaimed.

### 3. Soneso Stellar Agent Wallet (`Soneso/stellar-agent-wallet`)

- **Stack:** CLI (`stellar-agent`) + MCP server (`stellar-agent-mcp`) enabling AI agents to hold funds and execute Stellar/Soroban transactions under user-configured spending limits and policy rules.
- **Pre-signing policy-gate fit:** **Strong conceptual fit.** AI agent wallets are a primary consumer of defense-in-depth pre-signing gates: evaluating the assembled `TransactionEnvelope` with `soroban-authscope check-tx` in an isolated process outside the agent's prompt loop provides an independent, fail-closed check on contracts, functions, and `arg_bounds` spend limits bound to `envelope_xdr_sha256`.
- **Smallest useful integration experiment:** Invoke `soroban-authscope check-tx` as an external pre-signing hook before the wallet's local key signs an agent-constructed Soroban transaction.
- **Permission / status:** Research only; external adoption unclaimed.

## Summary

The single highest-leverage external validation step is a narrow, reproducible integration harness against a Rust relayer pipeline (`OpenZeppelin/relayer` Stellar signer path) or a lightweight TypeScript/WASM adapter for `stellar/smart-account-kit`, tested on real Stellar Testnet RPC simulation outputs without claiming upstream adoption until merged.
