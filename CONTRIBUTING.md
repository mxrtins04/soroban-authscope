# Contributing

Use Bash, Git, a native Rust build toolchain, and Rust 1.95.0 with `rustfmt` and `clippy`. The repository pins Rust via `rust-toolchain.toml` and Cargo dependencies via `Cargo.lock`. From a clean clone run `./scripts/verify-all.sh`. To prime the dependency cache, run `cargo fetch --locked`. With Rust and dependencies already installed, `CARGO_NET_OFFLINE=true ./scripts/verify-all.sh` runs without network access.

For policy changes, include an authorization entry that is accepted and a nearby entry that fails for the intended rule. Assert the path and exit status. For changes to protocol handling, keep the source of each fixture and prove the encoded data survives inspection without changing variant or value.

## Bounded contributor work

| Task | Reason and acceptance check |
| --- | --- |
| Check an envelope's complete authorization set | Integrators currently extract entries themselves. Support one documented envelope shape and identify each entry by operation and entry index. Test fee-bump and unsupported operation handling before claiming either form. |
| Bind the result to the input bytes | Help signing callers detect a swapped entry between checking and signing. Specify which bytes are hashed and prove equivalent base64 formatting and byte mutations behave as documented. |
| Add a simulation-derived fixture | Validate ingestion against an independent Stellar RPC producer. Retain the exact entry, producer version, and an offline test with a nearby policy failure. |
| Extend coverage for delegate entries | Give wallets a way to pin a declared delegate tree without implying signature verification. Test delegate reordering, missing delegates, substitutions, and a re-encoded fixture. |
| Add a bounded numeric policy operator | Let spend policies express a limit rather than an exact amount. Define accepted `ScVal` tags and test the inclusive boundary, mixed-width rejection, and overflow behavior. |
| Fuzz the untrusted input paths | Exercise nested `ScVal`, malformed union tags, lengths, and policy JSON. Seed from the current positive and negative XDR fixtures, document an offline reproducible invocation after setup, and turn any finding into a regression. |
