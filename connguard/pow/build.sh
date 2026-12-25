#!/usr/bin/env bash
# Rebuilds static-web/guard/pow.wasm from this crate with connguard's Cargo.lock.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
RUSTFLAGS="-C strip=symbols --remap-path-prefix=$HOME=~" \
  cargo rustc --locked --release -p connguard-pow --target wasm32-unknown-unknown --crate-type cdylib
cp target/wasm32-unknown-unknown/release/connguard_pow.wasm static-web/guard/pow.wasm
