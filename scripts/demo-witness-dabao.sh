#!/usr/bin/env bash
# The Xous hosted-mode demo with Witness's anti-rollback tip anchored in a REAL
# Baochip-1x one-way counter on a Dabao connected over USB.
#
#   witness-owc-emu  --(USB CDC: "fg owc N" / "fg owcinc N")-->  Dabao one-way counter #N (RRAM)
#
# Needs the FrostGuard bare-metal firmware on the board (it exposes spare counters
# 201..=254 as read / +1 only). Real counters never go down, so each run takes a fresh
# counter that still reads 0; the read-back at the end comes straight from the chip.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
DEV=${WITNESS_OWC_DEVICE:-/dev/ttyACM0}

owc() {  # owc <cmd> <index>  ->  prints the counter value (stdlib only, no pyserial)
  python3 - "$DEV" "$1" "$2" <<'PY'
import os, sys, termios, time, tty
dev, cmd, idx = sys.argv[1], sys.argv[2], sys.argv[3]
fd = os.open(dev, os.O_RDWR | os.O_NOCTTY)
tty.setraw(fd)
a = termios.tcgetattr(fd); a[6][termios.VMIN] = 0; a[6][termios.VTIME] = 2; termios.tcsetattr(fd, termios.TCSANOW, a)
while os.read(fd, 4096): pass
os.write(fd, f"{cmd} {idx}\r".encode())
buf, t = b"", time.time()
while time.time() - t < 5:
    buf += os.read(fd, 1024)
    for line in buf.decode(errors="replace").splitlines():
        if line.startswith("FG OK owc "):
            print(line.split()[-1]); sys.exit(0)
        if line.startswith("FG ERR "):
            print(line, file=sys.stderr); sys.exit(1)
print("no reply from the Dabao", file=sys.stderr); sys.exit(1)
PY
}

[[ -e $DEV ]] || { echo "no Dabao at $DEV"; exit 1; }
if [[ -z ${WITNESS_OWC_INDEX:-} ]]; then
  for i in $(seq 201 254); do
    if [[ $(owc "fg owc" "$i") == 0 ]]; then WITNESS_OWC_INDEX=$i; break; fi
  done
fi
[[ -n ${WITNESS_OWC_INDEX:-} ]] || { echo "no unused spare counter left (201..254)"; exit 1; }
before=$(owc "fg owc" "$WITNESS_OWC_INDEX")
printf '\n\033[1;36m== Real hardware: Dabao one-way counter #%s on %s ==\033[0m\n' "$WITNESS_OWC_INDEX" "$DEV"
printf '  read from the chip before the demo: %s\n' "$before"

export WITNESS_OWC_DEVICE=$DEV WITNESS_OWC_INDEX
"$ROOT/scripts/demo-witness-xous.sh"

after=$(owc "fg owc" "$WITNESS_OWC_INDEX")
printf '\n\033[1;36m== Real hardware: read back from the Dabao ==\033[0m\n'
printf '  one-way counter #%s: %s -> %s (RRAM, increments only; no command can lower it)\n' "$WITNESS_OWC_INDEX" "$before" "$after"
(( after > before )) || { printf '  \033[1;31mFAIL\033[0m the device tip never reached the hardware counter\n'; exit 1; }
printf '  \033[1;32mPASS\033[0m Witness'"'"'s anti-rollback tip lives in Baochip-1x silicon\n'
