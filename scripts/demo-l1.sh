#!/usr/bin/env bash
# S2: the device authenticates headers with the beacon sync committee (BLS), not an
# oracle key. Starts a Kurtosis devnet (geth + lodestar, mainnet preset: 512-member sync
# committee, 3 s slots), waits for finality, then runs witness-l1. Exits non-zero on FAIL.
#
#   scripts/demo-l1.sh                  # mainnet preset: 512 keys, two finality waits (~15 min)
#   PRESET=minimal scripts/demo-l1.sh   # 32 keys, committee rotates every ~3 min: the
#                                       # device rotates its anchor during the run
#   QUICK=1 scripts/demo-l1.sh          # one finality wait
#   KEEP=1 ...                          # keep the enclave afterwards
#
# The faucet key is a throwaway devnet key generated into $WORK (never in git).
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$PATH:$HOME/.foundry/bin:$HOME/.local/bin"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$HOME/.witness-target}"
PRESET="${PRESET:-mainnet}"
WORK="${WITNESS_WORK:-$HOME/.witness-work/l1}"   # not /tmp: WSL can wipe it on restart
ENCLAVE="${ENCLAVE:-witness-l1-$PRESET}"
PKG="github.com/ethpandaops/ethereum-package@58ea169e11461dc5bfd4a91bb03dce2873e252a1"
mkdir -p "$WORK"; chmod 700 "$WORK"
KLOG="$WORK/kurtosis-$PRESET.log"

(cd contracts && forge build -q)
cargo build -q --release -p witness-host --bin witness-l1

if [[ ! -s $WORK/faucet.json ]]; then
  cast wallet new --json > "$WORK/faucet.json"
fi
FAUCET=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["data"][0]["address"])' "$WORK/faucet.json")
sed -e "s/@FAUCET@/$FAUCET/" -e "s/@PRESET@/$PRESET/" scripts/kurtosis-l1.yaml.in > "$WORK/args.yaml"

if ! kurtosis enclave inspect "$ENCLAVE" >/dev/null 2>&1; then
  echo "== starting the devnet (enclave $ENCLAVE, $PRESET preset); log in $KLOG =="
  kurtosis run --enclave "$ENCLAVE" "$PKG" --args-file "$WORK/args.yaml" > "$KLOG" 2>&1 < /dev/null
fi
[[ -n ${KEEP:-} ]] || trap 'kurtosis enclave rm -f "$ENCLAVE" >/dev/null 2>&1 || true' EXIT
EL="http://$(kurtosis port print "$ENCLAVE" el-1-geth-lodestar rpc | sed 's#^http://##')"
CL="$(kurtosis port print "$ENCLAVE" cl-1-lodestar-geth http)"
echo "  EL $EL   CL $CL"

"$CARGO_TARGET_DIR/release/witness-l1" --el "$EL" --cl "$CL" --faucet-key-file "$WORK/faucet.json" \
  --out contracts/out $([[ $PRESET == minimal ]] && echo --min-period 1) --prefix "$([[ $PRESET == mainnet ]] && echo l1- || echo "l1-$PRESET-")"   ${QUICK:+--quick} ${WITNESS_CAPTURE:+--capture "$WITNESS_CAPTURE"}
