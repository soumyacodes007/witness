#!/usr/bin/env bash
# PRD stretch S1: the Witness verify pipeline on RV32IMAC (the Baochip-1x ISA).
# Builds witness-core without std for riscv32imac-unknown-none-elf, runs it on the
# captured fixtures under QEMU virt with -icount shift=0 (exact retired-instruction
# counts), checks that rv32 computes byte-for-byte the same analysis as x86, and
# prints instruction counts, heap and stack. QEMU runs in Docker (bench/qemu).
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$HOME/.witness-target}
RV_TARGET=${WITNESS_RV32_TARGET:-$HOME/.witness-rv32-target}
WORK=${WITNESS_WORK:-/tmp/witness-rv32}
mkdir -p "$WORK"

rustup target add riscv32imac-unknown-none-elf > /dev/null 2>&1 || true
cargo run -q -p witness-proto --example fixtures_postcard -- fixtures bench/rv32/data > /dev/null
(cd bench/rv32 && CARGO_TARGET_DIR=$RV_TARGET cargo build -q --release)
ELF=$RV_TARGET/riscv32imac-unknown-none-elf/release/witness-bench-rv32
cp "$ELF" "$WORK/bench.elf"
docker image inspect witness-qemu > /dev/null 2>&1 || docker build -q -t witness-qemu bench/qemu > /dev/null
docker run --rm -v "$WORK:/w" witness-qemu qemu-system-riscv32 -machine virt -bios none -nographic \
  -m 512M -icount shift=0 -kernel /w/bench.elf | tr -d '\r' > "$WORK/out.txt"
grep -q '^DONE' "$WORK/out.txt" || { cat "$WORK/out.txt"; echo "FAIL: bench did not finish"; exit 1; }

python3 - "$WORK/out.txt" bench/rv32/data/expected-x86.txt "$ELF" <<'PY'
import sys, os
out = open(sys.argv[1]).read().splitlines()
exp = {l.split("|")[1]: l.split("|")[2] for l in open(sys.argv[2]).read().splitlines() if l}
got = {l.split("|")[1]: l.split("|")[2] for l in out if l.startswith("WIRE|")}
rows = [l.split("|")[1:] for l in out if l.startswith("RESULT|") and not l.startswith("RESULT|fixture")]
sign = int([l for l in out if l.startswith("SIGN|")][0].split("|")[2])
stack = int([l for l in out if l.startswith("STACK|")][0].split("|")[2])
MHZ = 350
print(f"{'fixture':<26}{'bundle':>8}{'header':>9}{'proofs':>9}{'pipeline':>10}{'heap peak':>11}  {'@350MHz CPI 1-2':<17} outcome")
worst_heap = 0
for name, size, dec, h, p, full, peak, outcome in rows:
    h, p, full, peak, dec = int(h), int(p), int(full), int(peak), int(dec)
    worst_heap = max(worst_heap, peak + dec)
    ms = f"{full / MHZ / 1000:.0f}-{2 * full / MHZ / 1000:.0f} ms"
    print(f"{name:<26}{int(size)//1024:>6}Ki{h/1e6:>8.1f}M{p/1e6:>8.1f}M{full/1e6:>9.1f}M{(peak+dec)//1024:>9}Ki  {ms:<17} {outcome}")
print(f"secp256k1 sign (signer): {sign/1e6:.1f}M instructions ({sign/MHZ/1000:.0f}-{2*sign/MHZ/1000:.0f} ms)")
print(f"peak stack: {stack//1024} KiB; worst heap (decoded request + pipeline peak): {worst_heap//1024} KiB of the Dabao's 2048 KiB SRAM")
print(f"rv32 ELF (bench, fixtures embedded): {os.path.getsize(sys.argv[3])//1024} KiB")
bad = [k for k in exp if got.get(k) != exp[k]]
for k in sorted(exp):
    print(f"  {'PASS' if got.get(k) == exp[k] else 'FAIL'} rv32 analysis == x86 analysis (keccak of the verify->signer hand-off): {k} {exp[k][:18]}...")
if bad or len(got) != len(exp):
    sys.exit(1)
if worst_heap + stack > 1024 * 1024:
    print("  FAIL: does not fit in 1 MiB"); sys.exit(1)
print("  PASS heap + stack fit in 1 MiB (half the Dabao's SRAM)")
PY
