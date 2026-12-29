# CLI and policy format

```text
soroban-authscope inspect <xdr-file|->
soroban-authscope check <xdr-file|-> --policy <policy.json>
soroban-authscope inspect-tx <tx-envelope-file|->
soroban-authscope check-tx <tx-envelope-file|-> --policy <policy.json> [--allow-non-soroban]
soroban-authscope --version | -V
```

`inspect` and `check` accept one base64-encoded `SorobanAuthorizationEntry` in a UTF-8 text file or on standard input. `inspect-tx` and `check-tx` accept a base64-encoded Stellar `TransactionEnvelope` (`Tx` v1 or `TxFeeBump` wrapping `Tx` v1), extract every `InvokeHostFunction` operation's complete authorization set by `(operation_index, entry_index)`, and by default fail (`unexpected_non_soroban_operations`, exit 2) if classic non-Soroban operations are present unless `--allow-non-soroban` is passed. Each input file is limited to 256 KiB. XDR parsing has an additional nesting budget of 64 generated reader frames.

## Read the decision

All commands print one JSON object to standard output. Version 1 includes `schema_version`, `status`, `credential_verification`, `runtime_authorization`, and canonical XDR SHA-256 digests (`entry_xdr_sha256` for entry commands, `envelope_xdr_sha256` plus per-entry `entry_xdr_sha256` for envelope commands). The verification fields are always `not_checked`.

| Exit | Status | Meaning |
| --- | --- | --- |
| 0 | `decoded` | Inspection succeeded. The report contains `entry` and `entry_xdr_base64`. |
| 0 | `policy_pass` | The configured rules evaluated with zero findings. |
| 2 | `policy_fail` | At least one rule failed. |
| 1 | Error status | Input, policy, evaluation, or report delivery failed. |

Each finding includes `rule_id`, a zero-based child-index `path`, the observed contract/function chain in `calls`, and a diagnostic `message`. `[]` is the root. If a required path is absent, `calls` is empty and the message names the expected call. A known unsupported construct produces `unsupported_policy_input` with a path and reason. The XDR crate sometimes shares an error between malformed data and an unknown discriminant, reported as `invalid_or_unsupported_xdr`. Integrations should use exit code and status together. Treat a missing report, nonzero exit, or unrecognized status as a failure to grant permission.

## Write a policy

Start with the [fixture policy](../examples/flagship/policy.json). Substitute trusted contract IDs, expected calls, and arguments supplied by the application independently of the entry.

The top-level object has `schema_version: 1` and 1 to 64 `rules`. Each rule has a unique `id` and a `condition`. IDs and function names use 1 to 32 ASCII alphanumeric or underscore bytes. Contract targets must be canonical Stellar contract addresses. All rules must hold. A deny match still fails if an allowlist admits it. Policy loading rejects unknown fields in rule and policy objects, duplicate rule IDs, repeated singleton conditions, repeated list members, and duplicate required paths.

| Condition `type` | Fields | Check |
| --- | --- | --- |
| `allow_contracts` / `deny_contracts` | `contracts` | Compare every target to the list. |
| `allow_functions` / `deny_functions` | `calls` | Compare every exact `{"contract":"C…","function":"transfer"}` pair to the list. |
| `credential` | `kind`, `address`, `delegates` | Compare the declared credential arm and address. `address` and `address_v2` require a G or C address. `address_with_delegates` (CAP-71) additionally pins the exact ordered `delegates` tree (`address` + optional `nested_delegates`). `source_account` carries no address in a standalone entry. |
| `muxed_contracts` | `targets` | Opt in to CAP-0084 `MuxedContract` (`W…`) invocation targets by listing exact `{"contract":"C…","id":42}` pairs (`id` is an unsigned 64-bit integer). Without this rule any muxed target fails closed (`unsupported_policy_input`, exit 1); with it, unlisted pairs fail (`policy_fail`, exit 2) and base-contract allow/deny rules still apply to `C…`. |
| `max_depth` | `depth` | Maximum inclusive number of invocation edges from the root. |
| `require_call` | `path`, `call`, `args`, `child_count` | Require the call at the given path, the complete ordered argument vector, and the exact direct child count. |
| `arg_bounds` | `path`, `arg_index`, `value_type`, `min`, `max` | Enforce inclusive numeric bounds (`u32`, `i32`, `u64`, `i64`, `u128`, `i128`, string-encoded) at `(path, arg_index)` with strict `ScVal` tag matching (no cross-width coercion). Repeatable across distinct `(path, arg_index)` pairs. |

Arguments use the serde representation of the pinned Stellar `ScVal` type. For example, `{"u32":1}` differs from `{"i128":"1"}`. An address argument looks like `{"address":"G…"}`. Use the decoded `entry` to see the representation. Equality compares the XDR data structure including union arms, order, and optional values. To require an entire tree, specify every expected node and its direct child count as the fixture policy does. An allowlist alone permits any arrangement of the listed calls.

## Legacy inputs

`xdr <base64-or-file>` is an inspection alias for older callers. Migrate XDR policy flags to a JSON policy and use `check`. The original XDR decoder library method now returns the protocol type. Its old verifier helper was removed.

The positional JSON trace command still accepts a bare node or schema 1.0/2.0 envelope. It checks caller-supplied fields such as `is_authorized`, synthetic wildcard markers, and repeated contracts on a branch. The separate `host-capture` mock SDK demo is disabled in default builds and gated behind `--features legacy-mock-demo`. Both support `text`, `markdown`, and `json` reports. Legacy JSON reports label the source and unchecked verification states. The CLI no longer advertises or emits SARIF.
