# Known limitations

| Boundary | Effect |
| --- | --- |
| One standalone entry | Extract and check each required entry from the transaction yourself. The utility cannot prove you supplied the full set or identify the operation source account from `SourceAccount` credentials. |
| Declarative app rules | A rule can compare fields present in the entry. A policy cannot infer transfer semantics from a function name, constrain arguments omitted by `require_auth_for_args`, predict contract execution, or associate an arbitrary contract ID with a trusted asset. |
| Address credentials | Policy compares the declared top-level address and credential kind. A matching address with a void or invalid signature can satisfy policy. Network, signature preimage, account thresholds, expiry, and nonce are outside policy evaluation. |
| Known XDR outside the policy subset | Contract creation, delegate credential trees, non-account/non-contract credential addresses, non-contract targets, and symbols outside the documented subset cannot produce a policy pass. Inspection retains recognized XDR variants. |
| Pinned XDR schema and limits | Input outside the generated XDR schema and resource bounds can fail to decode. The suite samples `ScVal` fidelity and does not cover every protocol variant or future release. |
| Legacy trace and mock capture | The supplied flags and synthetic wildcard markers are fixture data. The mock SDK demo omits fields and bypasses credential authentication. The legacy SARIF library renderer is unvalidated for interoperability. |
| Operational use | The library accepts typed values from callers, while file and XDR read limits are enforced by the CLI and decoder. Callers should keep the exact checked entry bytes bound to any signing or submission operation. AuthScope has no wallet, RPC adapter, or production integration evidence. |

The evidence currently covers local execution. See [EVIDENCE.md](EVIDENCE.md) for the hosted CI status.
