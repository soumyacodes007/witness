#!/usr/bin/env bash
# Cross-build the five Witness Xous processes for the Baochip-1x CPU
# (riscv32imac-unknown-xous-elf) and print their sizes. PRD stretch S1.
#
# Needs: the Xous rv32 std for the toolchain below (betrusted-io/rust release
# riscv32imac-unknown-xous_<ver>.zip unzipped into `rustc +<ver> --print sysroot`; this is
# what `cargo xtask install-toolkit` does), and xous-core for its getrandom patch
# (randomness from the chip's TRNG service). The hosted-mode lockfile is restored after.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
TC=${XOUS_RUST:-1.99.1}
XOUS_CORE=${XOUS_CORE:-$HOME/xous-core}
OUT=${WITNESS_XOUS_RV32_TARGET:-$HOME/.witness-xous-rv32}
T=riscv32imac-unknown-xous-elf
cd "$ROOT/xous"
cp Cargo.lock "$OUT.lock.bak" 2>/dev/null || { mkdir -p "$OUT"; cp Cargo.lock "$OUT.lock.bak"; }
trap 'cp "$OUT.lock.bak" Cargo.lock' EXIT
PATCH=(--config "patch.crates-io.getrandom.path=\"$XOUS_CORE/imports/getrandom\"")
cargo +"$TC" update -q "${PATCH[@]}" -p getrandom@0.2.17 --precise 0.2.12 2>/dev/null || true
CARGO_TARGET_DIR=$OUT cargo +"$TC" build -q --release --target $T "${PATCH[@]}"
SIZE=$(rustc +"$TC" --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/bin/llvm-size
[[ -x $SIZE ]] || SIZE=$(ls ~/.rustup/toolchains/*/lib/rustlib/x86_64-unknown-linux-gnu/bin/llvm-size | head -1)
printf '%-18s %10s %10s %10s %10s\n' process text rodata data+bss file
for p in witness-usb witness-verify witness-signer witness-ui witness-owc-emu; do
  f=$OUT/$T/release/$p
  "$SIZE" -A "$f" | awk -v p=$p -v fs=$(stat -c %s "$f") '
    $1==".text"{t=$2} $1==".rodata"{r=$2} $1==".data"||$1==".bss"||$1==".sdata"||$1==".sbss"{d+=$2}
    END{printf "%-18s %9dK %9dK %9dK %9dK\n", p, t/1024, r/1024, d/1024, fs/1024}'
done
