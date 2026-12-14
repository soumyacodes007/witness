#!/usr/bin/env bash
# S4: Hegota (EIP-7851 SETSELFDELEGATE, draft) on the Witness device.
# A LeanKey device (simulator) provisions a leanSig key; its public key id is pinned in
# the Witness config. The Witness device then rules on migrations that would disable the
# account's ECDSA key forever. Proofs come from a Prague Anvil devnet; nothing is
# broadcast, because no chain runs 0xA7 yet. Exits non-zero on any FAIL.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$PATH:$HOME/.foundry/bin"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$HOME/.witness-target}"
PORT="${WITNESS_PORT:-8547}"
WORK="${WITNESS_WORK:-/tmp/witness-hegota}"
LEANKEY="${LEANKEY_DIR:-/mnt/c/Users/$USER/Desktop/dibalo-ethereum-signer}"
LK_BIN="${LEANKEY_BIN:-$HOME/.leankey-target/release}"
# lean32 = EIP-8310 production parameters (lifetime 2^32, 2^18 active epochs). Its
# keygen takes about a minute on the release simulator; LK_PARAMS=toy8 for a quick run.
LK_PARAMS="${LK_PARAMS:-lean32}"
rm -rf "$WORK"; mkdir -p "$WORK"

(cd contracts && forge build -q)
cargo build -q --release -p witness-host --bin witness-hegota
if [[ ! -x $LK_BIN/leankey-sim || ! -x $LK_BIN/leankey-bridge ]]; then
  (cd "$LEANKEY" && CARGO_TARGET_DIR="$HOME/.leankey-target" cargo build -q --release -p leankey-sim -p leankey-bridge)
fi

"$LK_BIN/leankey-sim" serve --state "$WORK/lk" --tcp 127.0.0.1:7730 --block 8 >"$WORK/leankey.log" 2>&1 &
LK=$!
anvil --hardfork prague --port "$PORT" --chain-id 31337 >"$WORK/anvil.log" 2>&1 &
ANVIL=$!
trap 'kill $ANVIL $LK 2>/dev/null || true' EXIT
for _ in $(seq 1 100); do
  curl -s -X POST -H 'content-type: application/json' \
    --data '{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}' "http://127.0.0.1:$PORT" >/dev/null 2>&1 && break
  sleep 0.1
done

echo "== LeanKey device: provision a leanSig key ($LK_PARAMS params), read its public key =="
t0=$(date +%s)
"$LK_BIN/leankey-bridge" call --device tcp:127.0.0.1:7730 provision --params "$LK_PARAMS" >"$WORK/provision.json"
grep -q "\"Provisioned\"" "$WORK/provision.json" || { cat "$WORK/provision.json"; exit 1; }
echo "  keygen on the LeanKey device: $(( $(date +%s) - t0 )) s"
echo "  params: $(grep -A3 '"params"' "$WORK/provision.json" | tr -d ' \n')"
PK=$("$LK_BIN/leankey-bridge" call --device tcp:127.0.0.1:7730 pubkey | sed -n 's/.*"pubkey_hex": *"\([0-9a-f]*\)".*/\1/p')
[[ -n $PK ]] || { echo "no pubkey from LeanKey"; exit 1; }
echo "  leanSig pubkey $PK"

"$CARGO_TARGET_DIR/release/witness-hegota" --rpc "http://127.0.0.1:$PORT" --out contracts/out --pq-pubkey-hex "$PK" --pq-params "$LK_PARAMS" "$@"
