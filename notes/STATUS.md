# Witness: status

Last updated 2026-12-14. Deadline: submit before 2026-12-15 9pm ET.
A box is ticked only with evidence: a command, and what it printed.

## Milestones (PRD §10)

### M0 Repo, workspaces, devnet, contracts: done
- [x] Workspaces:
  - the host workspace (`crates/`)
  - the Xous workspace (`xous/`, its own Cargo.lock)
  - Foundry (`contracts/`)
- [x] `scripts/setup.sh` fetches forge-std v1.18.0 and Safe v1.4.1 at pinned tags.
  `contracts/lib` is not vendored.
- [x] The demo deploys everything on Anvil `--hardfork prague` and prints the
  addresses (see `notes/evidence/xous-hosted-demo.log`, "setup").
- Decision: there is no separate `devnet-up.sh`. Each demo script starts its own fresh
  Anvil, so runs are reproducible.

### M1 witness-core proofs, ProvenDb, revm, effects: done
- [x] `cargo test -p witness-core`: 7 fixture tests and 1 unit test pass:
  - `honest_bundles_verify_and_produce_a_locked_plan`
  - `honest_effects_match_what_the_intent_does`
  - `bybit_bundle_is_refused_and_shows_the_implementation_swap` (DELEGATECALL and the
    slot-0 write are detected)
  - `flipping_any_byte_of_any_proof_node_is_refused`: exhaustive, not sampled
  - `removing_any_account_slot_or_code_is_refused`: `MissingState` / `BadProof`
  - `forged_claims_are_refused`
  - `header_must_come_from_the_pinned_oracle_and_not_be_stale`
- [x] Fixtures are captured from the devnet with `WITNESS_CAPTURE=fixtures
  scripts/demo-witness.sh`. They contain public chain data only.

### M2 Lock contracts: done
- [x] `cd contracts && forge test`: `Suite result: ok. 8 passed; 0 failed`.
  - honest deposit
  - floor at the exact edge
  - TOCTOU upgrade reverts with `WitnessFloor`
  - ETH floor
  - allowance cap
  - only-self
  - check without snapshot
  - deadline
- [x] Safe invariant change: covered end to end. Attack 1 is refused before signing,
  and `lockSafeConfig` is in the bounds for every Safe tx. **Gap:** there is no
  dedicated Foundry test that mutates the Safe config inside a locked MultiSend.

### M3 witness-host, oracle, tamper, blind wallet: done
- [x] The host builds a bundle for every demo intent with the `eth_getProof`
  recorder.
- Decision: there is no separate `evil-rpc` or `blind-wallet` crate. The host's
  `tamper` module applies the evil-RPC edits (ForgeBalance, ForgeCode, DropSlot) to a
  real bundle, and stale headers come from a genuine old oracle head. `chain::BlindWallet`
  is the baseline signer. Same attacks, fewer moving parts.

### M4 Policy, bounds, signer, differential: done
- [x] `scripts/demo-witness.sh`: `== RESULT: 26 PASS, 0 FAIL ==` (device in-process).
- [x] Differential (PRD §11). For each honest included transaction, the node's
  `debug_traceTransaction` prestateTracer diff and the receipt's Transfer logs are
  compared with the device's simulated effects: storage before and after, balances
  (with the fee added back for the sender) and Transfer logs.
  - `PASS differential delegation: simulated = on-chain (0 slots, 2 balances, 0 Transfer logs)`
  - `PASS differential approve: simulated = on-chain (1 slots, 2 balances, 0 Transfer logs)`
  - `PASS differential ETH send: simulated = on-chain (0 slots, 3 balances, 0 Transfer logs)`
  - `PASS differential Safe payment: simulated = on-chain (3 slots, 2 balances, 1 Transfer logs)`
  - The comparator itself is tested: `cargo test -p witness-host` (2 passed). It
    reports a wrong slot, an extra slot, a missing slot, a 1-wei error, an untouched
    account losing ETH, and a wrong Transfer amount.
  - **Limit:** the effects compared are the *unwrapped* intent's. The chain runs the
    wrapped one, and they agree because the lock writes only transient storage.
- Decision on TOCTOU staging: Anvil automine stays on. The attacker's upgrade is mined
  between the device signing and the signed tx being sent, which gives the same
  ordering as manual mining.
- Decision on the TOCTOU asset: the demo uses a 1000 USDC deposit instead of the
  PRD's 10 ETH. This exercises token floors, and the ETH floor is covered by
  `forge test`.

### M5 Xous hosted mode: done
- [x] Five processes (`witness-usb`, `witness-verify`, `witness-signer`, `witness-ui`,
  `witness-owc-emu`) under the real hosted Xous kernel (xous-core `19bdc46`). Every
  server is registered with a connection limit of 1.
- [x] `scripts/demo-witness-xous.sh` (transcript: `notes/evidence/xous-hosted-demo.log`):
  ```
  == RESULT: 26 PASS, 0 FAIL ==        (full attack demo, signed by the Xous device)
  PASS the key is in witness-signer's RAM (positive control) and in no other process:
       not witness-verify, witness-usb, witness-ui, nor the kernel that carried every IPC message
  PASS same address, same tip after power off/on
  PASS tip did not go back (35 -> 47): the one-way counter rounds it UP to the end of its bucket
  == RESULT: 4 PASS, 0 FAIL (Xous hosted mode) ==
  ```
- [x] "The verify process has no key" is asserted by scanning RAM, which is stronger
  than "no file handle".
  - `scripts/xous-run.py` boots the kernel as its child, so Yama `ptrace_scope=1`
    lets it read `/proc/<pid>/mem`.
  - It searches every process for the 32-byte key, both big-endian and byte-reversed.
  - The signer must contain it (positive control: it matched big-endian). Every other
    process must not.
- [x] `cargo test -p witness-proto`: 7 passed (v2 added
  `rotation_crosses_frames_and_ipc_and_the_signer_checks_it`, below).
  - `split_device_matches_single_process_device_byte_for_byte`: all 4 fixtures, through
    a real IPC buffer; outcome, screens and button prompts are identical
  - `signer_refuses_a_plan_the_verify_process_made_up`: a forged calldata or Safe `to`
    is refused before any button press
  - `signer_refuses_bounds_that_do_not_match_the_plan`
  - framing, resync and oversize tests
- [x] `witness-usb` links only the framing: `witness-proto` with default features off,
  so no EVM, no message types and no key code. Checked by
  `cargo check -p witness-proto --no-default-features`.
- Per-request device time in hosted mode is 70–270 ms. Frames are 10–30 KiB in
  postcard, and the largest bundle is the Safe payment at 58 KiB as JSON.

### M6 README, threat model, pitch, video: partly done
- [x] `README.md`: results table, architecture, lock, threat model, limits, pinned
  versions, how to run.
- [ ] Demo video. **Not recorded** (the user records it).
- [ ] Pitch text: the wording is in PRD §13; it is not yet adapted for submission.

## Stretch goals (PRD §3)

### S1 rv32 build and measurements: done
- [x] `scripts/bench-rv32.sh`: `witness-core` built `no_std` for
  `riscv32imac-unknown-none-elf` (the Baochip-1x ISA), run bare-metal on QEMU virt
  with `-icount shift=0`, so `minstret` is an exact instruction count. QEMU 8.2.2
  runs in Docker (`bench/qemu`).

  ```
  fixture                     bundle   header   proofs  pipeline  heap peak  @350MHz CPI 1-2   outcome
  honest-eth-send               10Ki    11.7M     2.9M     15.3M      332Ki  44-88 ms          plan ready to sign
  vault-deposit                 15Ki    11.7M     4.3M     17.7M      330Ki  50-101 ms         plan ready to sign
  honest-safe-usdc              29Ki    11.7M     8.4M     26.1M      379Ki  74-149 ms         plan ready to sign
  bybit-safe-delegatecall       20Ki    11.7M     5.6M     18.6M      337Ki  53-106 ms         refused UnknownDelegatecall
  hegota-migrate                11Ki    11.7M     3.1M     15.7M      324Ki  45-90 ms          plan ready to sign
  l1-delegation                 56Ki   189.0M     1.3M    190.4M      154Ki  544-1088 ms       plan ready to sign
  l1-eth-send                   63Ki   189.0M     3.6M    193.3M      376Ki  552-1105 ms       plan ready to sign
  l1-minimal-delegation         10Ki   164.0M     1.2M    165.3M       51Ki  472-944 ms        plan ready to sign
  l1-minimal-eth-send           17Ki   164.0M     3.6M    168.3M      337Ki  481-962 ms        plan ready to sign
  secp256k1 sign (signer): 4.0M instructions (11-23 ms)
  peak stack: 36 KiB; worst heap (decoded request + pipeline peak): 379 KiB of the Dabao's 2048 KiB SRAM
    PASS rv32 analysis == x86 analysis (keccak of the verify->signer hand-off): all 9 fixtures
    PASS heap + stack fit in 1 MiB (half the Dabao's SRAM)
  ```
- [x] Cross-architecture: for all 9 fixtures, `keccak(postcard(VerifiedWire))` on rv32
  equals x86 (`bench/rv32/data/expected-x86.txt`).
- [x] `scripts/build-xous-rv32.sh`: the five Xous processes build for
  `riscv32imac-unknown-xous-elf`. Text sizes: usb 105K, verify 2235K, signer 517K,
  ui 190K, owc 109K.
- Not measured: real silicon. The ms column assumes CPI 1–2 at 350 MHz; caches and
  RRAM wait states on the Dabao are unknown. The bench `.text` is 2.4 MB (revm + BLS
  + k256), against the Dabao's 4 MiB RRAM.
- L1 cost: the BLS check is 189M instructions with 512 keys and 164M with 32 (0.5–1.1 s
  estimated). The pairing dominates; aggregating 480 more keys adds only ~25M. It is
  `bls12_381` 0.8 with no assembly, so a hand-tuned pairing would cut this.

### S2 BLS light client (L1 headers): done
- [x] `crates/witness-core/src/lightclient.rs`, `no_std`:
  - SSZ merkleization and branch checks: committee gindex 86, finality 169,
    execution 25 (Electra and later layouts)
  - bootstrap against a pinned checkpoint root
  - BLS FastAggregateVerify (`BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_`) as one
    multi-Miller loop
  - needs at least 2/3 of 512 signers; accepts finalized heads only
- [x] `DeviceConfig.l1` set ⇒ oracle signatures are refused. The screen line reads
  `L1: finalized, signed by N/512 of the sync committee`.
- [x] `scripts/demo-l1.sh` on a Kurtosis devnet (ethereum-package `58ea169`, geth
  `--gcmode=archive --syncmode=full` + lodestar, mainnet preset, 3 s slots):
  **14 PASS, 0 FAIL**. Log: `notes/evidence/l1-devnet-demo.log`.
  - bootstrap of the slot-64 checkpoint: 512 keys proven in the checkpoint state and
    subgroup-checked in 185 ms (x86); one swapped key is refused
  - the device signs a 7702 delegation on an L1-verified bundle, it is mined, and the
    differential check matches
  - refused as `BadHeader`:
    - one flipped signature bit
    - 300/512 signers
    - a lying finalized state root
    - a newer attested slot
    - the unfinalized latest block under a valid finality proof
    - an oracle-style head with no L1 proof
  - an honest 1 ETH send on a later finalized block; differential matches
  - replay of the earlier genuine finality update is refused `StaleHeader`
- [x] `cargo test -p witness-core --test l1` (fixture `l1-delegation.json`, real
  lodestar data): 3 passed. The 7 tamper cases above are all refused, and an oracle
  head is refused when L1 is pinned.
- Fixed on the way: geth in snap-sync mode stalls at block 2 on a one-node devnet.
  `--syncmode=full` is now in `scripts/kurtosis-l1.yaml.in`. The node serves no
  bootstrap for genesis, so the demo waits for the first post-genesis finalized
  checkpoint.
- [x] **Committee rotation.** `lightclient::rotate` and `Signer::rotate_l1`. The
  device takes the next committee only from a `LightClientUpdate` that meets all of:
  - signed by 2/3 of the current committee
  - attested and finalized in the current period
  - the next committee proven at gindex 87

  The committee size comes from the network (512 or 32), fixed at bootstrap.
- [x] `PRESET=minimal scripts/demo-l1.sh` (32 keys, a new committee every 64 slots):
  **19 PASS, 0 FAIL**. Log: `notes/evidence/l1-minimal-rotation-demo.log`.
  - Bootstrap at a period-1 checkpoint; delegation, differential and all 6 header
    attacks.
  - Then the chain enters period 2:
    - a head signed by the period-2 committee is refused before rotating
    - forged updates are refused: a swapped next key, a flipped signature, under 2/3
    - the device rotates on the real update (finalized in period 1, 32/32 signed)
    - a 1 ETH send under the new committee; differential matches
    - the old head is refused as signed by a past committee
- [x] `tests/l1.rs`: 6 passed. Two of them use the real rotation fixture:
  - `rotation_moves_the_anchor_to_the_next_committee`: and it cannot be re-applied
  - `forged_rotations_are_refused`: a swapped key, the aggregate key, the next
    branch, the signature, participation, the finality branch, a short committee
- [x] **Osaka.** `DeviceConfig.spec` (Prague | Osaka) selects the device's EVM rules,
  including the EIP-7825 per-tx gas cap. `witness-l1` provisions Osaka, which the
  Fulu-genesis devnet runs. Test: `l1_bundles_simulate_under_osaka_the_devnets_fork`.
- Limits:
  - Lodestar's stored update for the **genesis period** predates finality, so a device
    anchored in period 0 cannot rotate. The device does not relax its rule; the demo
    bootstraps in period 1 (`--min-period 1`).
  - (Fixed 2026-12-14) Rotation used to be in-process only; see "Rotation on Xous"
    below.
  - The mainnet-preset fixtures were captured before `spec` existed and default to
    Prague in their config. The Osaka test re-runs them under Osaka and they pass.
  - The light client trusts 2/3 of the sync committee, the same as every Ethereum
    light client.

- [x] **Rotation on Xous** (frame protocol **v2**):
  - `Request::RotateL1 { update }` → `Response::Rotated(Ok(period) | Err(refusal))`;
    `PROTOCOL_VERSION` 1 → 2, so a v1 peer's frames are rejected (`Version`), not
    misparsed.
  - `witness-verify` (no key) forwards `SignerReq::RotateL1` **unchecked**: a
    compromised verify process cannot install a committee. `witness-signer` runs
    `lightclient::rotate`, writes `config.json` to a temp file and renames it before
    answering (and rolls back in memory if the write fails), then shows
    "SYNC COMMITTEE ROTATED". No button press: a valid update needs no user
    judgment, and an invalid one changes nothing.
  - `witness-l1 --device tcp://… --buttons …` drives the whole L1 run against Xous;
    `witness-l1 --hello` prints address, tip, L1 period and committee root.
  - `XOUS=1 PRESET=minimal scripts/demo-l1.sh`: **20 PASS, 0 FAIL**, then the power
    cycle **PASS**. Log: `notes/evidence/l1-xous-rotation-demo.log`.
    - The witness-signer log shows three `REFUSED rotation` lines (swapped next key,
      flipped signature, 18/32) and `rotated L1 anchor: period 1 -> 2`.
    - After rotating, the device reports anchor period 2, 32 keys, equal to the
      host's independently derived anchor.
    - Before and after the power cycle: same device, tip 111, period 2, committee
      root `0x6c85…7065`.
  - Test `rotation_crosses_frames_and_ipc_and_the_signer_checks_it`: the real
    rotation fixture through a frame and a 256 KiB IPC page; a forged update leaves
    the anchor alone; a v1 frame is rejected.
  - The first attempt failed: on a fresh enclave, finality stayed at slot 0 for 20
    minutes, and a retry hung in `kurtosis run` before any service started.
    `kurtosis engine restart` fixed it (the same fix as before). That run also showed
    the script set its cleanup trap too late, which leaked a Xous instance; the trap
    is now set before Xous boots.

### S3 real Dabao + OLED + buttons: not done (no hardware)
- No Dabao is connected. On 2026-12-14 the USB devices were the webcam and the
  Bluetooth adapter only, with no UF2 drive. **No hardware action was taken.** No
  flashing, boot-chain, lifecycle or OWC change was made.
- Ready for it: the rv32 Xous process builds (S1) and the button-box protocol the UI
  uses. Not written: the OLED/GPIO drivers and the `xtask` image. Flashing needs the
  user's explicit go-ahead.

### S4 EIP-7851 + leanSig check: done (device side; EIP-8141 not executed)
- [x] The device's EVM runs `SETSELFDELEGATE` (0xA7), as specified in EIP-7851
  (draft):
  - pops the delegate
  - halts in a static context
  - halts unless `address(this)` holds a 23-byte `0xef0100`/`0xef0101` indicator
  - halts on a zero delegate
  - gas: 100, plus 9000 if the indicator changes
  - ends the frame like an empty `RETURN`
  - the write is deferred to the end of the transaction and dropped if any enclosing
    frame reverted

  It is enabled by `DeviceConfig.hegota`.
- [x] The effect `delegation_changes` shows on screen as `ECDSA KEY DISABLED FOREVER`.
  Policy:
  - into the pinned `WitnessPQAccount` with the user's own leanSig key id ⇒ a
    PERMANENT warning and a double confirm
  - another PQ key, another delegate, or one with no code ⇒ `PermanentLockout`
  - an unpinned migrator ⇒ `UnknownDelegatecall`
- [x] `WitnessAccount.migrateToPQ(migrator, pqKey, pqAccount)` (onlySelf) stores the
  key id at `keccak256("witness.pq.key")` and DELEGATECALLs a raw helper (runtime
  `0x600035a7`). The stub is `WitnessPQAccount`.
- [x] `scripts/demo-hegota.sh`: **13 PASS, 0 FAIL**. Log: `notes/evidence/hegota-demo.log`.
  - A LeanKey simulator provisions a leanSig key with **`lean32`**, the EIP-8310
    production parameters (lifetime 2^32, dimension 46, base 8, target sum 200,
    2^18 active epochs). Keygen took 47 s on the release simulator (52 s in a separate
    timing run). The public key is 52 bytes, the same size as toy8's: it is the Merkle
    root plus the public parameter. Its keccak is the pinned key id. `LK_PARAMS=toy8`
    gives a quick run.
  - Honest migration: the effect is seen; REJECT signs nothing; a double confirm signs.
  - Refused `PermanentLockout` (×3): the attacker's key, another PQ account, the
    attacker's EOA.
  - Refused `UnknownDelegatecall`: an unpinned migrator.
  - A pre-Hegota device sees `ExecutionFailed`.
- [x] Tests:
  - `cargo test -p witness-core`, 7 opcode unit tests in `exec.rs`: the write is
    recorded; no opcode before Hegota; a reverted frame discards it; the static
    context halts; plain code or a zero delegate halts; write gas only on change;
    odd `0xef` code never panics.
  - `tests/hegota.rs` (fixture `hegota-migrate.json`): 5 passed.
- Bug found and fixed: revm 43 `Bytecode::new_raw` **panics** on `0xef0101` code. On a
  Hegota chain, any bundle that touched a migrated account would have crashed the
  device. `db::bytecode()` maps it to the same 7702 delegation and never panics. The
  host recorder uses it too.
- Not done:
  - Nothing is broadcast. No client runs 0xA7, so the migration is signed but not
    sent.
  - EIP-8141 frame transactions (type 0x06, APPROVE, the LEANSPHINCS verifier) are
    not executed. `WitnessPQAccount` only exposes the key id.
  - The key is LeanKey's leanSig (`lean32`), not 8141's 36-byte LEANSPHINCS key.
    Keygen ran on the LeanKey simulator on x86, not on a Dabao.
  - The pending-indicator gas rule is simplified (we compare with the stored code, not
    an earlier pending write in the same tx).

### S5 proof-bundle spec: done
- [x] `docs/proof-bundle.md`: format, verification order, L0/L1, MPT rules, the
  fail-closed table, Hegota execution, the builder, measured sizes and cost, security
  notes, test vectors.

## Known gaps and honest notes
- Hosted mode is process isolation on Linux, not MMU isolation on silicon.
- The rollback test deletes the tip record. Restoring an *older record from the same
  counter bucket* would be accepted. This is the bucket design (`shift = 4`, a window
  of 16 blocks), and that window is the residual rollback.
- `witness-ui` in hosted mode mirrors the screen to a TCP "button box". The demo's box
  presses as scripted. No client, or a closed socket, counts as REJECT.
- PRD §15 open questions, as decided:
  1. Device role: 1 of 3 owners, threshold 2.
  2. `slippage_bps`: 0 (exact).
  3. Gas lock: no.
  4. Oracle: one key.

## Session log
- 2026-12-14: Built M0–M4 (in-process demo, 21 PASS). Then M5:
  - `witness-proto`, the core `wire` module and the five Xous processes
  - the host device link and button box
  - the RAM-scan launcher and the power-cycle and rollback checks
  - the REJECT-press check and the differential check

  Final: in-process 26 PASS; Xous 26 + 4 PASS; `cargo test --workspace` 16 passed;
  `forge test` 8 passed.
- 2026-12-14 (later): stretch goals.
  - S1 rv32 bench, 6 fixtures; cross-arch hashes match.
  - S2 L1 light client, 14 PASS on the Kurtosis devnet.
  - S4 EIP-7851 on the device, 13 PASS, plus the revm `0xef0101` panic fix.
  - S5 spec.
  - S3 blocked: no hardware.

  Regression: in-process 26 PASS; Xous hosted 26 + 4 PASS; `cargo test --workspace`
  33 passed; `forge test` 8 passed.
- 2026-12-14 (evening):
  - Repo at github.com/soumyacodes007/witness (private).
  - Closed two gaps:
    - sync-committee rotation (minimal-preset devnet, 19 PASS)
    - the Osaka EVM spec
  - Fixed a doubled fixture prefix and a size-specific tamper test.
  - `cargo test --workspace`: 36 passed.
- 2026-12-14 (night):
  - Rotation on the Xous device: frame protocol v2 (`RotateL1`); the signer checks and
    persists it. `XOUS=1 PRESET=minimal scripts/demo-l1.sh`: 20 PASS + power cycle.
  - Hegota demo now uses a production-size leanSig key (LeanKey `lean32`, EIP-8310
    params): 13 PASS, keygen 47 s.
  - `cargo test --workspace`: 37 passed.
