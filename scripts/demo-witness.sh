#!/usr/bin/env bash
# Witness end-to-end demo on a fresh local Anvil devnet (Prague: EIP-7702 + transient storage).
# Every outcome is asserted; exits non-zero on any FAIL.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$PATH:$HOME/.foundry/bin"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$HOME/.witness-target}"
PORT="${WITNESS_PORT:-8545}"
WORK="${WITNESS_WORK:-/tmp/witness-demo}"
mkdir -p "$WORK"

(cd contracts && forge build -q)
cargo build -q --release -p witness-host --bin witness-demo

anvil --hardfork prague --port "$PORT" --chain-id 31337 >"$WORK/anvil.log" 2>&1 &
ANVIL=$!
trap 'kill $ANVIL 2>/dev/null || true' EXIT
for _ in $(seq 1 100); do
  curl -s -X POST -H 'content-type: application/json' \
    --data '{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}' "http://127.0.0.1:$PORT" >/dev/null 2>&1 && break
  sleep 0.1
done

"$CARGO_TARGET_DIR/release/witness-demo" --rpc "http://127.0.0.1:$PORT" --out contracts/out ${WITNESS_CAPTURE:+--capture "$WITNESS_CAPTURE"}
