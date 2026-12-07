#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

for tool in git cargo rustc; do
    if ! command -v "$tool" >/dev/null; then
        printf 'Missing prerequisite: %s\n' "$tool" >&2
        exit 1
    fi
done

printf 'Repository HEAD: '
git rev-parse HEAD
if [[ -n "$(git status --porcelain)" ]]; then
    printf 'Checking a working tree with local changes.\n'
fi
uname -sm
rustc --version
cargo --version
cargo fmt --version
cargo clippy --version

export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}"
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
cargo test --locked --doc

cargo run --locked --quiet -- inspect examples/flagship/router-swap.xdr.b64
cargo run --locked --quiet -- check examples/flagship/router-swap.xdr.b64 \
    --policy examples/flagship/policy.json
cargo run --locked --quiet -- check examples/testnet-rpc/xlm-sac-transfer.xdr.b64 \
    --policy examples/testnet-rpc/policy.json

code=0
cargo run --locked --quiet -- check examples/flagship/wrong-recipient.xdr.b64 \
    --policy examples/flagship/policy.json || code=$?
if [[ "$code" -ne 2 ]]; then
    printf 'Expected policy rejection (exit 2) for the wrong recipient, got %s\n' "$code" >&2
    exit 1
fi
