# Architecture

The decoder returns the generated `stellar_xdr::SorobanAuthorizationEntry` directly. Its credential union retains the source-account case, address credential variants, signatures, and delegate data where encoded. Each invocation retains its function union, arguments as `ScVal`, and ordered children. Unknown discriminants that the pinned crate cannot read return an input error.

`inspect` renders the entry as typed JSON and emits canonical XDR so callers can retain the exact protocol representation independent of JSON number handling. `check` loads a bounded, versioned policy. The evaluator visits every invocation in preorder, evaluates the applicable rules in file order, then checks credential and missing-path constraints. Recognized unsupported inputs abort evaluation with an explicit status. An argument comparison uses typed XDR equality, including tag, width, order, and signedness.

The command reports policy compliance independently from authentication. It does not build signing preimages, check account thresholds, verify signatures, look up nonce or ledger state, or call `__check_auth`. No runtime behavior is inferred from the authorization tree, which can omit arguments and calls outside the signer’s authorization contexts.

The legacy trace types and `StrictVerifier` read test data or user-supplied claims. The XDR path has no conversion to those types. The test SDK runs separately. One test exercises the host's actual authorization matching against its built-in Stellar Asset Contract. The older router-to-vault demo uses mock recording.

The protocol and SDK sources used here are the [Stellar authorization XDR](https://github.com/stellar/stellar-xdr/blob/main/Stellar-transaction.x), the [Stellar value XDR](https://github.com/stellar/stellar-xdr/blob/main/Stellar-contract.x), and the generated types pinned by `Cargo.lock`. The [SDK authorization migration guide](https://stellar.github.io/js-stellar-sdk/migration/protocol-27-soroban-auth/) explains why legacy and v2 address arms must stay distinct.
