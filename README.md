# Witness

**A hardware wallet that proves what a transaction does, and makes the chain enforce it.**

Today a hardware wallet shows you calldata, or a simulation that a server ran for you.
Both trust the host. Bybit's signers approved a "transfer" that was really a
DELEGATECALL swapping their Safe's implementation. A simulation can also be honest
when you sign and wrong by the time the transaction lands (TOCTOU).

Witness moves the simulation onto the device and anchors it to the chain. It then
binds the signature to the result:

1. **Proven state.** The host sends a *proof bundle*: an authenticated block header,
   Merkle-Patricia proofs for every account, storage slot and code blob the
   transaction touches, and the code itself. The device verifies every proof against
   the header's state root.
2. **On-device execution.** The device runs the transaction in
   [revm](https://github.com/bluealloy/revm) against **proven state only**. If
   execution reads anything that was not proven, it refuses (`MissingState`). It never
   falls back to the host.
3. **Effects, not calldata.** The screen shows what actually happens: ETH and token
   balance changes, approvals, DELEGATECALLs, storage writes to the account or Safe
   (implementation, owners, threshold, guard), code changes, and calls into
   upgradeable proxies. It is rendered by the signer from structured data, never from
   host text.
4. **Outcome lock.** The device does not sign the transaction it was given. It signs
   a wrapped transaction that runs the original between `WitnessAssert.snapshot()`
   and `WitnessAssert.check()`, with bounds taken from the simulation:
   - a minimum balance delta per asset
   - allowance caps
   - the account's code unchanged
   - the Safe's configuration unchanged
   - a deadline

   If the chain at inclusion differs from what you saw, for example because a proxy
   was upgraded after you signed, the transaction **reverts**.
5. **Anti-rollback.** The device keeps a tip (the highest block it has accepted) in a
   hardware one-way counter plus a MAC'd record. It refuses older headers, so a host
   cannot replay a genuine but stale view of the chain.

The device software runs as **real Xous processes** (the OS of the
[Baochip-1x](https://www.bunniestudios.com/blog/2026/baochip-1x-a-mostly-open-22nm-soc-for-high-assurance-applications/)
Dabao) in Xous hosted mode. Parsing and EVM execution run in a process that has
**no key**: a RAM scan of every process, run by the demo, shows this.

## Results

Two scripts produce all the results below; each asserts every line and exits non-zero
on any failure. The Xous transcript is saved in
[`notes/evidence/xous-hosted-demo.log`](notes/evidence/xous-hosted-demo.log).

| # | Attack (devnet, our own contracts) | Blind wallet (baseline) | Witness |
| --- | --- | --- | --- |
| 1 | **Bybit:** the UI asks for a USDC transfer. The Safe tx is a DELEGATECALL into a trojan that rewrites Safe slot 0 (the singleton), then sweeps | signed; **Safe drained** (ETH and USDC) | screen shows `DELEGATECALL into unknown code` and `SAFE IMPLEMENTATION CHANGES 0xCf7E… -> 0xa513…`; **refused** `UnknownDelegatecall`; Safe untouched |
| 2 | **EIP-7702 sweeper:** "claim airdrop" delegates the EOA to a sweeper, also tried with `chain_id = 0` | signed; **account drained** | **refused** `AuthChainIdZero` / `DelegateNotAllowlisted`, with the Hegotá line: *under EIP-7851 (draft) a delegation like this could become permanent* |
| 3 | **Forged state:** the host inflates a balance or swaps in fake code | n/a | **refused** `BadProof` / `CodeHashMismatch` |
| 4 | **Hidden state:** the host drops a storage slot the tx reads | n/a | **refused** `MissingState` (fails closed) |
| 5 | **Stale view:** a genuine old header and bundle | n/a | **refused** `StaleHeader` (device tip is newer) |
| 6 | **TOCTOU:** the vault deposit simulates benign; the attacker upgrades the proxy *after signing, before inclusion* | a simulate-then-sign wallet **lost all 1000 USDC** | the wrapped tx **reverts on-chain** with `WitnessFloor(#0 delta -1000000000 < min -100000000)`; USDC untouched |
| 7 | **Honest:** an ETH send from the EOA, a 5000 USDC payment from the 2-of-3 Safe, an unlimited approval (warns, needs a second press) | — | signed through the lock; balances change **exactly as shown**; a REJECT press signs nothing and does not move the tip |

**Differential check:** for each honest transaction, the device's revm-on-proven-state
result is compared with the devnet's actual state change. The actual side comes from
the node's `prestateTracer` diff plus the receipt logs. Every changed storage slot
(before and after), every balance (with the gas fee added back for the sender) and
every Transfer log must match. All four match.

**Xous hosted mode** (`scripts/demo-witness-xous.sh`):

```
== RESULT: 26 PASS, 0 FAIL ==                         (the full demo above, signed by the Xous device)
  PASS the key is in witness-signer's RAM (positive control) and in no other process:
       not witness-verify, witness-usb, witness-ui, nor the kernel that carried every IPC message
  PASS same address, same tip after power off/on
  PASS tip did not go back (35 -> 47): the one-way counter rounds it UP to the end of its bucket
== RESULT: 4 PASS, 0 FAIL (Xous hosted mode) ==
```

Each request takes 70–270 ms on the device side (x86-64 hosted mode, including IPC).
Bundles are 3–58 KiB as JSON and 10–30 KiB as postcard frames.

**Tests:**
- `cargo test --workspace`: 37 tests.
  - real-fixture proof tests: every flipped byte of every proof node is refused, and
    so is every removed account, slot or code
  - the split device behaves the same as the single-process device, byte for byte
  - the signer refuses a plan or bounds that the verify process made up
  - framing tests
  - negative tests for the differential checker
  - L1 fixtures (real lodestar data, 512- and 32-key committees): 7 tamper cases
    refused; an oracle head is refused when L1 is pinned; Osaka simulation
  - committee rotation on a real update; 7 forged variants refused
  - EIP-7851 opcode semantics: deferred write, revert discards it, static and
    non-delegated halt, write gas only on change; the Hegotá policy on a real bundle
- `forge test`: 8 lock tests.
  - the floor at its exact edge
  - TOCTOU upgrade reverts
  - ETH floor and allowance cap
  - only-self, no-snapshot and deadline checks

## Stretch goals

Three more scripts, each asserting every line (logs in `notes/evidence/`):

| | What | Result |
| --- | --- | --- |
| **S2 L1 headers** | `scripts/demo-l1.sh`: a Kurtosis devnet (geth + lodestar, mainnet preset, 512-member sync committee). The device is provisioned with a checkpoint and verifies the **BLS sync-committee signature**, the finality branch and the execution branch; there is no oracle key | **14 PASS**: a delegation and a 1 ETH send signed on L1-proven state (differential matches). Refused `BadHeader`: a flipped signature bit, 300/512 signers, a lying state root, a moved attested slot, an unfinalized block, an oracle-only head. An old genuine finality update is refused `StaleHeader` |
| **S2 rotation** | `PRESET=minimal scripts/demo-l1.sh`: 32-member committee, a new one every 64 slots | **19 PASS**: the device **rotates to the next committee** on a finalized `LightClientUpdate`. Before that, it refuses a next-period head and three forged updates. Afterwards it signs under the new committee and refuses heads from the old one |
| **S2 rotation on Xous** | `XOUS=1 PRESET=minimal scripts/demo-l1.sh`: the same run, signed by the five Xous processes; rotation is the v2 frame message `RotateL1` | **20 PASS + 1**: `witness-signer` refuses the three forged updates and rotates on the real one, then reports the same anchor the host derived. After a power cycle it holds the same key, tip and committee (`config.json` persisted) |
| **S4 Hegotá** | `scripts/demo-hegota.sh`: the device's EVM runs EIP-7851 `SETSELFDELEGATE` (0xA7, draft), so "your ECDSA key is disabled **forever**" is a simulated effect. The user's leanSig key comes from a LeanKey device | **13 PASS**: migrating into the pinned PQ account with *your* leanSig key gets a PERMANENT warning and a double confirm. Refused `PermanentLockout`: someone else's PQ key, another delegate, an empty delegate. Refused `UnknownDelegatecall`: an unpinned migrator |
| **S1 RV32IMAC** | `scripts/bench-rv32.sh`: `witness-core` `no_std` on the Baochip-1x ISA, QEMU `-icount` (exact instruction counts) | L0 pipeline 15–26 M instructions (≈ 45–150 ms at 350 MHz). The L1 BLS check is 164–189 M (≈ 0.5–1.1 s; the pairing dominates). Heap ≤ 379 KiB, stack 36 KiB. The rv32 analysis is byte-identical to x86 on all 9 fixtures |
| **S5 spec** | [`docs/proof-bundle.md`](docs/proof-bundle.md) | format, verification order, fail-closed rules, test vectors |
| S3 real Dabao | no board connected | **not done**; nothing flashed |

S4 also found a real crash: revm 43 panics on `0xef0101` code (the EIP-7851
indicator). On a Hegotá chain, any bundle touching a migrated account would have
crashed the device. Witness maps it itself.

## Architecture

```
 host (untrusted: dApp, RPC, bundle builder)
   │  frames: postcard + CRC-32 + COBS            ┌────────────── Xous (hosted mode) ───────────────┐
   └─────────────── TCP / USB ──────────────────▶ │ witness-usb      dumb frame pipe, no EVM, no key │
                                                  │   │ lend_mut                                     │
                                                  │ witness-verify   header → tip → proofs → revm →  │
                                                  │   │              effects → policy → bounds →     │
                                                  │   │              wrapped tx simulated. NO KEY.   │
                                                  │   ▼ VerifiedWire (postcard)                      │
                                                  │ witness-signer   re-derives the plan from        │
                                                  │   │   │          (intent, bounds, gas); refuses  │
                                                  │   │   │          if verify's plan differs;       │
                                                  │   │   │          renders the screen; asks;       │
                                                  │   │   │          advances tip; signs.            │
                                                  │   │   └──▶ witness-owc-emu  one-way counter      │
                                                  │   ▼                                              │
                                                  │ witness-ui       screen + buttons ◀── button box │
                                                  └──────────────────────────────────────────────────┘
```

- Every Xous server is registered with a connection limit of 1, so only the one
  process meant to call it can reach it.
- The host runs **the same analysis code** as the device, against an RPC
  `eth_getProof` recorder. That yields exactly the proofs the device will need,
  no more and no less.

### The outcome lock

**EOA (EIP-7702):**
- The device's account is delegated to `WitnessAccount`, which is allowlisted and
  checked by code hash.
- The device signs `execute(calls, bounds)` to itself.
- `execute` snapshots pre-balances in transient storage (EIP-1153), runs the calls,
  and then `WitnessAssert.check` enforces the bounds.

**Safe:**
- The device signs a Safe transaction that DELEGATECALLs `MultiSendCallOnly` with
  `[snapshot, original call, check]`.
- `lockSafeConfig` hashes the Safe's singleton, owners, threshold, guard and fallback
  handler before and after the call.
- To simulate, the device calls the real `execTransaction` with approved-hash
  signatures. The cosigners' `approvedHashes` entries are the only unproven state
  (storage overrides), and the screen shows them.

**Bounds:**
- An ETH floor is always included. Token floors come from simulated Transfer logs:
  losses get `slippage_bps` and gains become ≥ 0.
- Allowance caps come from Approval logs.

## Run it

Needs Linux or WSL, Rust stable (edition 2024), Foundry 1.10+, and python3.

```bash
scripts/setup.sh                 # fetch forge-std v1.18.0 + Safe v1.4.1, forge build
scripts/demo-witness.sh          # full demo, device in-process: 26 PASS
scripts/demo-witness-xous.sh     # same demo through the Xous processes + RAM scan + power cycle
scripts/demo-hegota.sh           # S4: EIP-7851 on the device (needs LeanKey's sim + bridge)
scripts/demo-l1.sh               # S2: sync-committee light client on Kurtosis (~15 min)
XOUS=1 PRESET=minimal scripts/demo-l1.sh   # S2 on the Xous device, with a committee rotation
scripts/bench-rv32.sh            # S1: RV32IMAC instruction counts under QEMU (Docker)
cargo test --workspace && (cd contracts && forge test)
```

`demo-witness-xous.sh` needs xous-core built for hosted mode at `$XOUS_CORE` (default
`~/xous-core`, tested at rev `19bdc46`). Build the kernel plus `xous-log`,
`xous-names` and `xous-ticktimer` with `--features hosted`; LeanKey's
`scripts/setup-xous.sh` does exactly this.

To capture new test fixtures: `WITNESS_CAPTURE=fixtures scripts/demo-witness.sh`
(public devnet data only, no keys).

## Threat model

**Assets:** the signing key; the user's funds and approvals; the integrity of the
account's code and the Safe's configuration.

**Adversaries:**
- **The host** controls the dApp, UI, RPC, bundle, USB and timing, plus the ordering
  of its own transactions.
- **An on-chain attacker** deploys contracts, upgrades proxies they control, and
  front-runs.
- **Rollback:** replaying old but genuine headers and bundles.

**Trusted:**
- the device firmware
- the header source (see L0 below)
- the allowlisted contracts (`WitnessAssert`, `WitnessAccount`, `MultiSendCallOnly`),
  pinned by code hash

| Attack | Defense |
| --- | --- |
| lies about state | MPT proofs against an authenticated header |
| hides state | `ProvenDb` fails closed (`MissingState`) |
| rollback | one-way counter + MAC'd tip record; tip only moves forward |
| state changes after signing | the outcome lock reverts the transaction |
| lies about the transaction | the signer signs only the wrapped transaction it re-derived itself |
| hostile bundle exploits the parser or EVM | parsing and revm run in `witness-verify`, which has no key (RAM scan) |

### Limits

- **Header trust.** The main demo runs at L0: one pinned header-oracle key, and an
  oracle that signs a false header defeats the proofs. L1 (S2) replaces it with the
  sync committee (2/3 of 512 BLS keys), the same assumption as any Ethereum light
  client. The device rotates committees itself, in-process and on Xous (frame
  protocol v2, `RotateL1`): the keyless verify process forwards the update and
  `witness-signer` checks and persists it. A device offline for more than one period
  (~27 h on mainnet) catches up one update per period, as long as the host can still
  fetch them.
- **Hegotá is draft.** EIP-7851 runs only in the device's EVM. No client executes
  0xA7, so the migration is signed but not broadcast. EIP-8141 frame transactions are
  not executed. The leanSig key is a production-size one (LeanKey `lean32`: the
  EIP-8310 parameters, 2^32 lifetime, 2^18 active epochs; ~50 s keygen on the
  simulator), but it is LeanKey's leanSig, not 8141's LEANSPHINCS key.
- **Hosted mode is process isolation, not hardware isolation.** The Xous processes run
  as Linux processes under the hosted kernel, so the RAM scan shows the *software*
  boundary. On a Dabao the same split is enforced by the MMU. We have **not** run
  Witness on the real board yet (S3).
- **Untracked assets.** The lock covers ETH, tokens with Transfer logs, allowances,
  the account's code and the Safe's configuration. It does not cover NFT ownership
  beyond `ApprovalForAll` warnings, or arbitrary protocol positions.
- **Gas is not locked.** A reverted lock still costs gas.
- **Timestamp drift.** Simulation runs as block N+1 at timestamp +12 s. Contracts that
  branch on exact time can behave differently on chain. The lock still enforces the
  bounds, so a time-dependent difference in the locked balances, allowances or code
  makes the transaction revert.
- **`BLOCKHASH`** is available only for the head block.
- **Not covered:** side channels and physical attacks.
- **Devnet only.** Every attack in this repo targets only contracts and keys the demo
  deploys on its own local Anvil.

## Pinned versions

| Component | Version |
| --- | --- |
| EVM | revm 43, spec from the device config: PRAGUE (EIP-7702, EIP-1153) or OSAKA (EIP-7825 gas cap) |
| Ethereum types | alloy-primitives 1, alloy-consensus/eips/signer 2.8, alloy-trie 0.9, alloy-sol-types 1.7 |
| Safe | safe-smart-account v1.4.1 (SafeL2, SafeProxyFactory, MultiSendCallOnly) |
| Solidity | solc 0.8.39, `evm_version = prague`, forge-std v1.18.0 |
| Devnet | Anvil 1.10.1 `--hardfork prague` |
| Xous | xous 0.9.71, xous-api-names 0.9.73, xous-api-log 0.1.71; hosted kernel at xous-core `19bdc46` |
| Wire protocol | `witness-proto` v1 (postcard + CRC-32 + COBS + 0x00, 512 KiB max frame) |
| Draft EIPs | EIP-7851 (draft): `SETSELFDELEGATE` in the device EVM; EIP-8141 (draft): referenced, not executed |
| L1 devnet | Kurtosis 1.23.0, ethereum-package `58ea169`, geth `--gcmode=archive --syncmode=full`, lodestar, mainnet preset |
| BLS | `bls12_381` 0.8 (no_std, pairings) |

## Layout

```
crates/witness-core    device logic: header, lightclient (L1/BLS), proofs, ProvenDb, revm exec
                       (+ EIP-7851), effects, policy, bounds, wrap, tip, screen, signer, wire
crates/witness-proto   framing + host/device messages + in-device IPC messages
crates/witness-host    RPC proof recorder, header oracle, device link, tamper, differential, demo
xous/                  witness-{usb,verify,signer,ui,owc-emu} + witness-xous-api (own workspace)
contracts/             WitnessAssert, WitnessAccount, demo contracts, Foundry tests
fixtures/              bundles captured from the devnet (public data only)
bench/                 rv32 bare-metal bench + QEMU image
docs/proof-bundle.md   the bundle format spec
scripts/               setup, demo-witness(-xous), demo-l1, demo-hegota, bench-rv32, xous-run.py
notes/STATUS.md        milestone checklist with evidence
```

Witness reuses the signer architecture of **LeanKey**, our post-quantum leanSig
validator signer for the Dabao: the frame format, the Xous process split and the
one-way-counter anti-rollback order.
