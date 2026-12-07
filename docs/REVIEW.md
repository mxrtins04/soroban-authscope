# Engineering review

> **Historical note:** The baseline audit below records the pre-hardening state at `822f4d0cac870d629a72d8299225c3e03fe435bf` and the initial standalone-entry revision `9ffec6de79ca91ef47296f8a8803a51bbcb5432e`. Subsequent revisions added `inspect-tx` / `check-tx` (`Tx` v1 and `TxFeeBump`), canonical XDR SHA-256 digest binding (`SigningGate`), opt-in CAP-71 `address_with_delegates`, `arg_bounds`, a live Stellar Testnet RPC XLM SAC fixture, Protocol 30 CAP-0084 fail-closed tests, and the `@stellar/stellar-sdk@17.5.0` `authorizeEntry` signing harness. See [EVIDENCE.md](EVIDENCE.md) and [EXTERNAL_VALIDATION.md](EXTERNAL_VALIDATION.md) for current verification.

## Baseline

The review started on `main` at `822f4d0cac870d629a72d8299225c3e03fe435bf`, tracking `mxrtins04/soroban-authscope`. The tracked and untracked source tree was clean. The lockfile, build artifacts, and planning notes were ignored. There were no applicable `AGENTS.md` files and no tracked GitHub Actions workflow. The source, tests, scripts, docs, and local notes were read before editing. Baseline Cargo tests passed with the existing dependency cache. Formatting failed. The SDK tests created snapshots in the repository.

The intended user is a wallet or relayer engineer who receives an authorization entry from an upstream component and needs to check it against application intent before signing. A contract engineer can run the same check in CI. For both, a meaningful result needs to identify the supplied entry, distinguish its credential type, and explain which configured rule failed at which call.

| Baseline claim | Implementation and proof |
| --- | --- |
| Parse real authorization XDR | The CLI accepted inline base64 or a file and read one generated protocol entry. Tests built small SourceAccount trees. The conversion discarded credentials, rewrote IDs as debug strings, converted function bytes lossily, widened `U32`, and collapsed most argument types into symbols. |
| Verify strict authorization from XDR | The decoder set every decoded node's `is_authorized` to true before `StrictAll` read it. Success proved neither credentials nor host authorization. Both host-create arms were converted to the same placeholder. XDR decoding had no resource limits. |
| Live multi-contract host verifier | The fixed router and vault actually ran as native SDK contracts. The capture used `mock_all_auths()`, discarded authorizers and arguments, assigned true to the projected nodes, and reported only the first tree in the CLI. Tests proved a recording was produced and depth/function flags could reject it. |
| Audit caller identity, scope, and exact arguments | The JSON trace checks used the input's own flags. Caller checks tested whether an optional string was nonempty. ExactArgsOnly rejected wildcard markers. There was no trusted expected argument vector or runtime comparison. Repeated contract IDs triggered a heuristic labelled as a cycle. |
| Enforce depth and function constraints | The legacy evaluator counted invocation edges from zero while a tree helper counted levels from one. CLI function lists used names rather than contract/name pairs. Findings reused the invalid identifier diagnostic. Unknown flags and formats were silently dropped. |
| Produce text, Markdown, JSON, and SARIF | The original CLI rendered all four. Markdown claimed verified security and checks beyond the configured rule. SARIF labelled every finding AUTH001. Tests checked serialization fields and labels, with no consumer validation. |
| Install and run documented examples on Rust 1.85 | The guide named a binary and subcommand that did not exist, and the README referenced a missing fixture. The resolved SDK requires Rust 1.91 or newer. |
| Reproduce the reviewer check | The original script defaulted to a developer-specific target directory, deleted `test_snapshots`, and suppressed demo output. The ignored lockfile prevented reproducing dependency resolution from a clone. |
| Show hosted CI and external contract validation | No baseline workflow or run for the exact SHA was found. Notes mentioned external targets. The baseline tests used constructed traces and a local mock demo. |

The positional command parsed a JSON envelope first, fell back to a bare trace on any envelope parse failure, and entered `StrictNonWildcard`. The XDR command decoded then entered `StrictAll`. The host command projected a recorded demo and entered the same strict evaluator. All three paths appended function filters before formatting. The old exit codes were 0 on success, 1 on I/O or decode errors, and 2 for findings. The core blocker was the XDR path's manufactured evidence of authorization. Fixing the input model had to precede adding rules.

### What the baseline tests established

- `auth_verification_test` used constructed nodes for compliant trees, missing child flags, wildcard markers, repeated contract IDs, depth, function filters, valid names, and a nonempty caller string. Its remaining cases exercised ASCII, JSON, Markdown, ANSI output, fixtures, and SARIF field strings.
- `negative_control_test` checked a constructed two-call trace, a deliberately false child flag, and a synthetic wildcard. It never executed a contract.
- `e2e_cli_test` checked unsupported trace version parsing, JSON serialization, Markdown content, and guide strings. The baseline suite in that file did not spawn the CLI.
- `xdr_decoder_test` and `xdr_policy_test` checked generated SourceAccount trees, nesting depth, and invalid base64. They did not establish credentials or rich value fidelity.
- `cli_e2e_test` spawned the binary for inline/file XDR, depth, allow/deny functions, report output, and mock host capture. Its Markdown assertion required the unsupported secure verdict.
- `host_capture_test` checked the recorded child tree, helper depth calls, and Markdown strings. It did not verify signatures.

The implementation order was native XDR decoding, explicit policy evaluation, fixture and adversarial checks, reproducibility and CI, then a second review of claims and trust boundaries.

## Alternatives

The comparison uses public source and published release metadata. Where no release was available, it describes the repository interface. A team can reproduce the same rule checks with an SDK and its own code.

| Tool | Existing capability | Overlap | Application-defined entry check | Evidence |
| --- | --- | --- | --- | --- |
| Stellar SDK and CLI | Decode XDR, build signing payloads, and sign entries. SDK handles protocol-specific credential arms. | Input, typed protocol data, signing workflow. | An application can write comparisons using SDK types. The reviewed commands and helpers lack a declarative policy check for a supplied entry. | [SDK migration](https://stellar.github.io/js-stellar-sdk/migration/protocol-27-soroban-auth/), [Stellar CLI](https://github.com/stellar/stellar-cli) |
| `@stellar-expert/tx-signers-inspector` | Discovers signers, weights, thresholds and delegated requirements, and verifies supported attached signatures. | Credential inspection and pre-signing decisions. | Documented controls concern signing feasibility and authentication. No rule interface for invocation paths or typed argument equality was found. | [Source and API](https://github.com/stellar-expert/stellar-tx-signers-inspector), [npm 3.0.0](https://registry.npmjs.org/@stellar-expert%2Ftx-signers-inspector/3.0.0) |
| `soroauth` | Builds, signs, and inspects standalone entry XDR, including delegate credentials. | Same input and credential inspection. | Signs the chosen invocation. Its documented validations cover signing constraints such as delegate order. | [Tagged CLI documentation](https://pkg.go.dev/github.com/soroauth/soroauth-go@v0.1.0/cmd/soroauth), [Package API](https://pkg.go.dev/github.com/soroauth/soroauth-go) |
| `soroauth-explain` | Offline XDR explanation in text/JSON, with strict exit status based on decoding confidence. | Closest overlap. Same input and a CI-friendly result. | Its strict mode answers whether it could explain the entry. The reviewed interface does not accept app-owned contract, path, and argument rules. | [Tagged CLI](https://pkg.go.dev/github.com/soroauth/soroauth-explain@v0.1.0/cmd/soroauth-explain), [Explanation API](https://pkg.go.dev/github.com/soroauth/soroauth-explain) |
| Stellar Developer Observatory | Explains failed transactions from fixtures or RPC evidence, including invalid authorization entries. | Authorization diagnostics and XDR evidence. | Its documented workflow diagnoses transaction failures. GitHub reports no release. | [Repository](https://github.com/The-Big-Danny/Stellar-Developer-Observatory) |
| TrapTrace / soroban-error-cli | The main branch runs RPC simulation and searches diagnostics for authorization keywords. The checker passes raw string entries through as raw text. | Preflight authorization diagnostics. | Its documented command does not take application-supplied rules for standalone entry bytes. | [Checker source](https://github.com/TrapTrace/soroban-error-cli/blob/main/traptrace_cli/auth_checker.py), [release v0.2.0](https://github.com/TrapTrace/soroban-error-cli/releases/tag/v0.2.0) |
| `soroban-fork` | Runs fork tests and exposes the latest recording-mode auth tree with arguments. | Native SDK execution and authorization trees. | The API lets tests inspect and assert on the tree in code. The reviewed release has no standalone policy CLI for supplied XDR. | [0.9.5 package](https://docs.rs/crate/soroban-fork/0.9.5), [Rust source](https://docs.rs/soroban-fork/latest/src/soroban_fork/lib.rs.html) |
| OpenZeppelin Stellar Accounts and Smart Account Kit | Context rules and policy contracts enforce operation scope, spending limits, and other application rules for smart accounts. The kit handles signing. | Concrete overlap in application policy. | Its scope and policies are tied to configured smart accounts. AuthScope checks entry bytes locally for a caller's own policy without account deployment. | [Smart Account policy](https://docs.openzeppelin.com/stellar-contracts/accounts/smart-account), [Smart Account Kit](https://github.com/stellar/smart-account-kit) |
| Scout Audit | Scans Soroban contract source for vulnerability patterns. | Security checks in CI. | The reviewed tool targets contract code. | [Source and releases](https://github.com/CoinFabrik/scout-audit) |

The remaining case for AuthScope is a versioned policy plus offline evaluation of one entry, with a machine-readable decision usable before signing or in CI. A team using an SDK and its own assertions can do the comparisons already. This tool needs to save enough integration work to justify its separate policy format.

## Skeptical review

| Question | Finding |
| --- | --- |
| 1–2. Is this a Stellar developer task with protocol-specific implementation? | Yes. The core reads Stellar authorization XDR and compares exact typed Soroban arguments and credential variants. Demand beyond the engineering use case remains unverified. |
| 3–5. Is the workflow complete and inspectable? | The standalone entry workflow is complete. The demo retains raw bytes and reports the invocation path and rule on rejection. A production signer still has to supply all entries, bind the decision to the same bytes, and consider the transaction context. |
| 6. Can the evaluator be fooled by a demo-only implementation? | The adverse fixture fails under the committed policy and passes after changing the recipient constraints. The separate built-in asset contract test uses a policy with different calls, credentials, and argument values. |
| 7–10. Are malformed input, credentials, and XDR fidelity handled honestly? | Malformed and unsupported inputs exit 1. Known unsupported arms can be inspected. Round trips cover sampled nested and non-UTF-8 data. Authentication remains unchecked. Full protocol coverage is unproven. |
| 11. Are the tests meaningful? | CLI tests assert status and code, the evaluator's tests check exact finding locations, and the built-in asset test observes host authorization diagnostics and balances. Legacy fixture tests carry weaker evidence. |
| 12. Has hosted CI passed on the reviewed revision? | GitHub Actions passed for the committed revision listed in [EVIDENCE.md](EVIDENCE.md). |
| 13. Can another developer reproduce the result? | The pinned Rust toolchain, lockfile, and reviewer script reproduce both flagship outcomes. See [EVIDENCE.md](EVIDENCE.md) for commands and observed results. |
| 14. Is there material differentiation? | The reviewed interfaces support signing, explanations, simulation, or deployed account rules. The narrower offline entry-policy interface combines typed constraints and required tree shape. No exhaustive market claim is supported. |
| 15–16. Are limits and contributor work visible? | The checkout documents unsupported constructs, scope boundaries, and six bounded tasks with acceptance expectations. |
| 17. Would it remain useful outside the grant? | Yes for a controlled entry-based approval rule or regression gate. A complete wallet integration and external usage remain unproven. |
