#!/usr/bin/env bash
# Witness as real Xous processes (Xous hosted mode), driven by the same devnet demo.
#
#   witness-demo --TCP frames--> [ Xous kernel (hosted) ]
#                                  witness-owc-emu   one-way counter (keystore stand-in)
#                                  witness-ui        screen + buttons  <--TCP-- button box (in witness-demo)
#                                  witness-signer    key, tip, plan re-derivation, signing   (trusted)
#                                  witness-verify    header, proofs, revm, policy, bounds    (NO key)
#                                  witness-usb       host link, dumb frame pipe              (untrusted)
#
# The processes talk only through Xous IPC, brokered by the real Xous kernel and name
# server. Then: a RAM scan proving the key lives only in witness-signer, and a power
# cycle proving the device keeps its key and its tip (anti-rollback).
#
#   (needs ~/xous-core built: see LeanKey's scripts/setup-xous.sh, or XOUS_CORE=...)
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
export PATH="$PATH:$HOME/.foundry/bin"
XOUS_CORE=${XOUS_CORE:-$HOME/xous-core}
XBIN=$XOUS_CORE/target/release
WX_TARGET=${WITNESS_XOUS_TARGET:-$HOME/.witness-xous-target}
WBIN=$WX_TARGET/release
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$HOME/.witness-target}
DEMO=$CARGO_TARGET_DIR/release/witness-demo
WORK=${WITNESS_WORK:-/tmp/witness-xous-demo}
PORT=${WITNESS_PORT:-8545}
export WITNESS_STATE=$WORK/state WITNESS_USB_ADDR=127.0.0.1:7720 WITNESS_BUTTONS_ADDR=127.0.0.1:7721

bold() { printf '\n\033[1;36m== %s ==\033[0m\n' "$*"; }
note() { printf '  %s\n' "$*"; }
pass() { printf '  \033[1;32mPASS\033[0m %s\n' "$*"; PASSES=$((PASSES + 1)); }
fail() { printf '  \033[1;31mFAIL\033[0m %s\n' "$*"; exit 1; }
PASSES=0

for b in xous-kernel xous-log xous-names xous-ticktimer; do
  [[ -x $XBIN/$b ]] || fail "$XBIN/$b missing: build xous-core in hosted mode first"
done

bold "Building contracts, the Witness Xous processes and the host demo"
(cd contracts && forge build -q)
(cd xous && CARGO_TARGET_DIR=$WX_TARGET cargo build -q --release)
cargo build -q --release -p witness-host --bin witness-demo
note "Xous processes: $WBIN/witness-{owc-emu,ui,signer,verify,usb}"

rm -rf "$WORK"; mkdir -p "$WORK"
XOUS_PID= ANVIL= BOOTS=0
cleanup() {
  [[ -n $XOUS_PID ]] && kill -- -"$XOUS_PID" 2>/dev/null || true
  [[ -n $ANVIL ]] && kill "$ANVIL" 2>/dev/null || true
}
trap cleanup EXIT

power_on() {
  BOOTS=$((BOOTS + 1))
  LOG=$WORK/xous-boot$BOOTS.log
  setsid python3 "$ROOT/scripts/xous-run.py" "$WORK" "$WITNESS_STATE/signer/key" \
    "$XBIN/xous-kernel" "$XBIN/xous-log" "$XBIN/xous-names" "$XBIN/xous-ticktimer" \
    "$WBIN/witness-owc-emu" "$WBIN/witness-ui" "$WBIN/witness-signer" "$WBIN/witness-verify" "$WBIN/witness-usb" \
    > "$LOG" 2>&1 &
  XOUS_PID=$!
  disown "$XOUS_PID"
  for _ in $(seq 200); do grep -q "usb-io up" "$LOG" && break; kill -0 "$XOUS_PID" 2>/dev/null || fail "Xous exited (see $LOG)"; sleep 0.1; done
  grep -q "usb-io up" "$LOG" || fail "Xous did not come up (see $LOG)"
  for _ in $(seq 100); do grep -q "signer up" "$LOG" && break; sleep 0.1; done  # a real counter read over USB takes a moment
  grep -E "witness_[a-z_]+.*(up|counter)" "$LOG" | sed -E 's/ \((witness-[a-z-]+)\/src\/main.rs:[0-9]+\)$//; s/^/      [xous] /' || true
}
power_off() {
  [[ -n $XOUS_PID ]] && kill -- -"$XOUS_PID" 2>/dev/null || true
  for _ in $(seq 50); do kill -0 "$XOUS_PID" 2>/dev/null || break; sleep 0.05; done
  XOUS_PID=
  sleep 0.3
}

bold "Booting Xous (hosted mode) with the five Witness processes"
power_on

anvil --hardfork prague --port "$PORT" --chain-id 31337 > "$WORK/anvil.log" 2>&1 &
ANVIL=$!
for _ in $(seq 100); do
  curl -s -X POST -H 'content-type: application/json' \
    --data '{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}' "http://127.0.0.1:$PORT" > /dev/null 2>&1 && break
  sleep 0.1
done

bold "The full attack demo, signed by the Xous device"
"$DEMO" --rpc "http://127.0.0.1:$PORT" --out contracts/out --device "tcp://$WITNESS_USB_ADDR" --buttons "$WITNESS_BUTTONS_ADDR" | tee "$WORK/demo.log"
grep -q "== RESULT: .* PASS, 0 FAIL ==" "$WORK/demo.log" || fail "demo had failures"
pass "attack demo through Xous: $(grep -oE '[0-9]+ PASS, 0 FAIL' "$WORK/demo.log")"
grep -q "verify up .*no key" "$LOG" && grep -qE "SIGNED (tx|Safe)" "$LOG" || fail "Xous log does not show verify/signer activity"
note "xous log: $(grep -c 'verified ' "$LOG") requests verified in witness-verify, $(grep -cE 'SIGNED|REFUSED|REJECTED' "$LOG") decisions in witness-signer"

bold "Where is the key? Scan every Xous process's RAM for it"
touch "$WORK/scan-request"
for _ in $(seq 300); do [[ -f $WORK/scan-result.json ]] && break; sleep 0.1; done
[[ -f $WORK/scan-result.json ]] || fail "RAM scan did not finish"
python3 - "$WORK/scan-result.json" <<'PY' || exit 1
import json, sys
r = json.load(open(sys.argv[1]))
has = {k: (v.get("key_be") or v.get("key_le")) for k, v in r.items() if "error" not in v}
for k, v in sorted(has.items()):
    print(f"      {k:<28} {'KEY PRESENT' if v else 'no key'}")
signer = [k for k in has if k.startswith("witness-signer")]
others = [k for k in has if not k.startswith("witness-signer") and not k.startswith("python")]
need = ["witness-verify", "witness-usb", "witness-ui", "xous-kernel"]
ok = len(signer) == 1 and has[signer[0]] and all(any(k.startswith(n) for k in others) for n in need)
leak = [k for k in others if has[k]]
if not ok:
    print("  FAIL scan incomplete or positive control missed (signer must hold the key)"); sys.exit(1)
if leak:
    print(f"  FAIL key found outside the signer: {leak}"); sys.exit(1)
PY
pass "the key is in witness-signer's RAM (positive control) and in no other process: not witness-verify, witness-usb, witness-ui, nor the kernel that carried every IPC message"

bold "Power cycle: the device keeps its key and its tip"
before=$("$DEMO" --hello --device "tcp://$WITNESS_USB_ADDR" --buttons "$WITNESS_BUTTONS_ADDR")
note "before: $before"
power_off
power_on
after=$("$DEMO" --hello --device "tcp://$WITNESS_USB_ADDR" --buttons "$WITNESS_BUTTONS_ADDR")
note "after:  $after"
[[ $before == "$after" ]] || fail "device identity or tip changed across a power cycle"
pass "same address, same tip after power off/on"

bold "Rollback: the host deletes the exact-tip record while the device is off"
power_off
rm -f "$WITNESS_STATE/signer/tip-record"
power_on
rolled=$("$DEMO" --hello --device "tcp://$WITNESS_USB_ADDR" --buttons "$WITNESS_BUTTONS_ADDR")
note "after:  $rolled"
t0=${before##* } t1=${rolled##* }
(( t1 >= t0 )) || fail "tip went backwards: $t0 -> $t1"
pass "tip did not go back ($t0 -> $t1): the one-way counter rounds it UP to the end of its bucket"

bold "RESULT: $PASSES PASS, 0 FAIL (Xous hosted mode)"
