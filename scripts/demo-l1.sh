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
#   XOUS=1 PRESET=minimal ...           # sign (and rotate) on the Xous device: the five
#                                       # Witness processes in hosted mode, then a power
#                                       # cycle shows the rotated anchor was persisted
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
L1BIN="$CARGO_TARGET_DIR/release/witness-l1"
# Before anything starts, so a failure at any step stops Xous and the enclave.
XOUS_PID=
cleanup() {
  [[ -n $XOUS_PID ]] && kill -- -"$XOUS_PID" 2>/dev/null || true
  [[ -n ${KEEP:-} ]] || kurtosis enclave rm -f "$ENCLAVE" >/dev/null 2>&1 || true
}
trap cleanup EXIT
DEVICE_ARGS=()
if [[ -n ${XOUS:-} ]]; then
  XBIN="${XOUS_CORE:-$HOME/xous-core}/target/release"
  WBIN="${WITNESS_XOUS_TARGET:-$HOME/.witness-xous-target}/release"
  for b in xous-kernel xous-log xous-names xous-ticktimer; do
    [[ -x $XBIN/$b ]] || { echo "$XBIN/$b missing: build xous-core in hosted mode first"; exit 1; }
  done
  (cd xous && CARGO_TARGET_DIR="${WITNESS_XOUS_TARGET:-$HOME/.witness-xous-target}" cargo build -q --release)
  XWORK="$WORK/xous"; rm -rf "$XWORK"; mkdir -p "$XWORK"
  export WITNESS_STATE="$XWORK/state" WITNESS_USB_ADDR=127.0.0.1:7720 WITNESS_BUTTONS_ADDR=127.0.0.1:7721
  BOOTS=0
  power_on() {
    BOOTS=$((BOOTS + 1)); local log="$XWORK/xous-boot$BOOTS.log"
    setsid python3 scripts/xous-run.py "$XWORK" "$WITNESS_STATE/signer/key" \
      "$XBIN/xous-kernel" "$XBIN/xous-log" "$XBIN/xous-names" "$XBIN/xous-ticktimer" \
      "$WBIN/witness-owc-emu" "$WBIN/witness-ui" "$WBIN/witness-signer" "$WBIN/witness-verify" "$WBIN/witness-usb" \
      > "$log" 2>&1 &
    XOUS_PID=$!; disown "$XOUS_PID"
    for _ in $(seq 200); do grep -q "usb-io up" "$log" && return 0; sleep 0.1; done
    echo "Xous did not come up (see $log)"; exit 1
  }
  power_off() { [[ -n $XOUS_PID ]] && kill -- -"$XOUS_PID" 2>/dev/null || true; XOUS_PID=; sleep 0.5; }
  echo "== booting Xous (hosted mode): witness-{owc-emu,ui,signer,verify,usb}; logs in $XWORK =="
  power_on
  DEVICE_ARGS=(--device "tcp://$WITNESS_USB_ADDR" --buttons "$WITNESS_BUTTONS_ADDR")
fi

if [[ ! -s $WORK/faucet.json ]]; then
  cast wallet new --json > "$WORK/faucet.json"
fi
FAUCET=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["data"][0]["address"])' "$WORK/faucet.json")
sed -e "s/@FAUCET@/$FAUCET/" -e "s/@PRESET@/$PRESET/" scripts/kurtosis-l1.yaml.in > "$WORK/args.yaml"

if ! kurtosis enclave inspect "$ENCLAVE" >/dev/null 2>&1; then
  echo "== starting the devnet (enclave $ENCLAVE, $PRESET preset); log in $KLOG =="
  kurtosis run --enclave "$ENCLAVE" "$PKG" --args-file "$WORK/args.yaml" > "$KLOG" 2>&1 < /dev/null
fi
EL="http://$(kurtosis port print "$ENCLAVE" el-1-geth-lodestar rpc | sed 's#^http://##')"
CL="$(kurtosis port print "$ENCLAVE" cl-1-lodestar-geth http)"
echo "  EL $EL   CL $CL"

"$L1BIN" "${DEVICE_ARGS[@]}" --el "$EL" --cl "$CL" --faucet-key-file "$WORK/faucet.json" \
  --out contracts/out $([[ $PRESET == minimal ]] && echo --min-period 1) --prefix "$([[ $PRESET == mainnet ]] && echo l1- || echo "l1-$PRESET-")"   ${QUICK:+--quick} ${WITNESS_CAPTURE:+--capture "$WITNESS_CAPTURE"}

if [[ -n ${XOUS:-} ]]; then
  echo
  echo "== Xous: power cycle; the rotated L1 anchor must survive (signer/config.json) =="
  before=$("$L1BIN" --hello "${DEVICE_ARGS[@]}" | tail -1)
  power_off; power_on
  after=$("$L1BIN" --hello "${DEVICE_ARGS[@]}" | tail -1)
  echo "  before: $before"; echo "  after:  $after"
  [[ $before == "$after" ]] || { echo "  FAIL  device state changed across a power cycle"; exit 1; }
  echo "  PASS  same key, tip and sync-committee period after a power cycle"
  echo "  witness-signer log (rotations it checked):"
  grep -h "rotated L1 anchor\|REFUSED rotation" "$XWORK"/xous-boot*.log | sed -E 's/ \(witness-[a-z-]+\/src\/main.rs:[0-9]+\)$//; s/^/    [xous] /'
fi
