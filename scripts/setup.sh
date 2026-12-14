#!/usr/bin/env bash
# Fetch the pinned Solidity dependencies (not vendored in git).
#   forge-std       v1.18.0
#   safe-contracts  v1.4.1  (Safe{Wallet} singleton, proxy factory, MultiSendCallOnly)
# Also needs: Rust (stable, edition 2024), Foundry 1.10+ (forge + anvil), python3.
# The Xous demo also needs xous-core built for hosted mode at $XOUS_CORE (default
# ~/xous-core): kernel + xous-log + xous-names + xous-ticktimer.
set -euo pipefail
cd "$(dirname "$0")/../contracts"
mkdir -p lib
[[ -d lib/forge-std ]] || git clone -q --depth 1 --branch v1.18.0 https://github.com/foundry-rs/forge-std lib/forge-std
[[ -d lib/safe-contracts ]] || git clone -q --depth 1 --branch v1.4.1 https://github.com/safe-global/safe-smart-account lib/safe-contracts
forge build -q && echo "contracts built"
