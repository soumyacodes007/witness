# Witness: PRD v1

> **A hardware wallet that proves what a transaction does, then makes the chain enforce it.**
> It runs on the Baochip-1x (Dabao board) under Xous.

| | |
| --- | --- |
| Status | Draft v1, 2026-12-14 |
| Hard deadline | **Submit before 2026-12-15 9pm ET** |
| Repo | `C:\Users\soumy\Desktop\witness` (new). Reuses crates from `C:\Users\soumy\Desktop\dibalo-ethereum-signer` (LeanKey). |
| Networks | Local devnet (Anvil, then Kurtosis) and optionally Sepolia. **Never mainnet.** |
| Supersedes | §5 of `dibalo-ethereum-signer/notes/PIVOT-BRIEF.md` |

---

## 1. Summary

A hardware wallet today signs **inputs** (`to`, `value`, `data`) and hopes the chain
produces the outcome the user expected. Witness closes that gap in three steps:

1. **It verifies the state.** The device checks every account, storage slot and code
   blob that the transaction touches. Each one comes with Merkle-Patricia proofs
   against a block header the device trusts. It accepts no simulation result from the
   host or from any third party.
2. **It runs the transaction itself.** It executes in revm, inside an MMU-isolated Xous
   process that has no access to the key. If execution touches state that wasn't
   proven, the device refuses. Witness then shows the real effects on the device's own
   screen.
3. **It locks the outcome on-chain.** The device turns those effects into **bounds**
   (balance floors, allowance caps, "Safe owners and implementation unchanged", "my
   account's code unchanged"). It wraps the transaction so that the EVM reverts it if
   the outcome falls outside the bounds. This defeats **TOCTOU**, the attack where state
   changes between signing and inclusion. TOCTOU breaks every simulation product today,
   Blockaid included.

**The rule that makes this work: what the user sees is what the chain enforces.** The
signer process renders the bounds itself, from the same structure it encodes on-chain.
Suppose the simulator were fooled or even compromised. The worst it can do is make the
user approve bounds they can read on the screen, and the chain still enforces those
bounds.

## 2. Background and problem

- **Bybit, February 2025, about $1.5B.** The signers' hardware wallets worked as
  designed. A compromised Safe web UI handed them an `execTransaction` that did a
  **DELEGATECALL** into an attacker contract, which overwrote the Safe's **slot 0**
  (its implementation, the "singleton"). The devices showed calldata, not the effect.
- **Clear Signing (ERC-7730, Ledger):** makes calldata readable. It describes what the
  call *says*, not what it *does*.
- **Transaction Check (Ledger + Blockaid):** outside providers simulate the transaction
  off-device and sign a report. The device only checks who wrote the report and that it
  matches the transaction. It **does not check the simulation.** Ledger calls it
  probabilistic, and it leaks the unsigned transaction to a third party.
- **TOCTOU:** every simulation, whether on-device or off, describes state at block N.
  An attacker can upgrade a proxy or change state at block N+1, before your transaction
  lands. A simulation can't close this gap. Only an on-chain check can.
- **EIP-7702 delegation phishing (live since Pectra):** drainer kits trick users into
  delegating their account to sweeper contracts. **Under the planned Hegotá upgrade,**
  EIP-7851 (a draft) would let one more signature **permanently** kill the ECDSA key.
  The same blind signature would then lose the account forever.
- **Research gap:** an ethresear.ch post ("Trust minimized transaction simulation using
  state proofs") proposes revm plus state proofs **in software only**. It notes that a
  hardware wallet can't check that a simulation matches what the transaction will do.
  We found no product that verifies the simulation on the device. Stacks has native
  post-conditions, and Phylax and EIP-7906 work on assertions. **No Ethereum hardware
  wallet derives post-conditions from a verified simulation.**

## 3. Goals and non-goals

### Goals (by the deadline)
- **G1.** A device pipeline in Xous hosted mode:
  `witness-usb` → `witness-verify` (sandboxed) → `witness-signer` → `witness-ui`, with a
  one-way counter.
- **G2.** Effects extraction that catches all six attacks in §9.
- **G3.** An on-chain outcome lock for **both** paths: a Safe (multisig) and an
  EIP-7702 account.
- **G4.** A local devnet with the six attacks, each shown twice: **blind wallet → loss**,
  then **Witness → refused or reverted**. Every outcome is asserted by a script
  (PASS/FAIL), the way LeanKey's demos work.
- **G5.** An honest README covering the threat model, the pinned spec versions, and
  the known limits.

### Stretch (in order)
- **S1.** Measure revm size and speed on `riscv32imac`, and record the numbers.
- **S2.** Verify headers trustlessly: sync-committee BLS checked on the device (level 1
  in §6.3) on a Kurtosis devnet.
- **S3.** Hardware: a real Dabao with an SPI OLED and a button, the key in the Baochip
  key store, and the counter in the keystore's one-way counter.
- **S4.** Simulate EIP-8141 frame transactions on frames-devnet. Block a 7851-style
  migration unless it installs the device's own leanSig key (reusing LeanKey).
- **S5.** A draft spec of the "proof bundle" format so other wallets (MetaMask, Rabby)
  could adopt it.

### Non-goals
- Mainnet, and real user funds.
- ERC-7730 metadata rendering. We show effects, not decoded calldata.
- Proving offchain ENS names (CCIP-read), or deciding that a token is "legitimate". A
  proven `symbol()` is still whatever the contract says.
- Bytecode auditing in general. Our policy is an allowlist plus simulated effects.
- Protecting assets that aren't in the lock's tracked set. This limit is stated in the
  README.

## 4. Audience and success criteria

**Judges:** btchip (Ledger co-founder), bunnie (Baochip designer), Mark.
btchip's feedback asked for: unique features, an attack demo, a devnet, and a creative
wallet.

**We win if the video shows:**
1. A Bybit-style attack draining a blind wallet, then caught by Witness with a clear
   on-device warning.
2. A TOCTOU front-run that a plain simulation misses, reverted on-chain by the lock.
3. A lying RPC caught by proofs, and a stale block caught by the one-way counter.
4. A 7702 sweeper delegation refused, plus the Hegotá line about it becoming
   permanent.
5. Real Xous processes with real IPC isolation (hosted mode), and an honest list of
   what's emulated.

## 5. Why the Baochip: claims we make and claims we don't

**We claim:**
- **Memory:** 2 MiB of SRAM at 350 MHz is enough to run an EVM against verified state.
  A secure element has only tens of KB of RAM.
- **Isolation:** Xous runs every component as an **MMU-isolated process**, as the
  default model. The parser and EVM, which handle hostile bytes, have no key in their
  address space.
- **One-way counters:** a hardware monotonic counter stops the host from rolling back
  the device's view of the chain.
- **Openness:** an open, inspectable chip (open RTL, IRIS), so "nothing hidden" covers
  the hardware too.

**We do NOT claim:**
- That STM32 or Trezor *can't*. They have an MPU and TrustZone. Say "harder, less RAM,
  not the OS default".
- That this is "first to sign outcomes" in general. Stacks did post-conditions first.
- That checkpoint mode has zero trust. Every light client starts from a checkpoint
  (weak subjectivity).

## 6. System design

### 6.1 Components

```
HOST (untrusted)                                DEVICE (Xous; hosted mode on Linux, or a Dabao)
----------------                                -----------------------------------------------
dApp / "compromised UI" script                  witness-usb      dumb frame pipe. Untrusted.
witness-host  (Rust CLI, alloy)                   │ IPC (lend_mut frame)
  - trace → access list                          witness-verify   SANDBOX. Verifies header +
  - eth_getProof / getCode / raw header           │              proofs, runs revm (fail-closed),
  - builds ProofBundle                            │              extracts Effects, proposes Bounds.
  - USB/TCP framed link ─────────────────────►    │              NO key, NO counter write.
evil-rpc (demo attacker proxy)                    │ IPC (Effects, Bounds, tx digest)
witness-oracle (L0 header signer, §6.3)          witness-signer   TRUSTED. Policy engine, builds the
blind-wallet (baseline, signs anything)           │              lock wrapper, renders Bounds itself,
                                                  │              waits for the button, signs (k256).
                                                 witness-ui       screen + button (hosted: terminal +
                                                  │              TCP "button" port)
                                                 owc              one-way counter (emulator in hosted
                                                                  mode; keystore OWC on the Dabao)
DEVNET: anvil (Prague) → later Kurtosis (EL+CL) / frames-devnet
CONTRACTS (Foundry): WitnessAssert, WitnessAccount (7702 delegate), Safe v1.4.1,
                     demo attackers (BybitImpl, Sweeper7702, UpgradeableVault + EvilImpl)
```

**Reused from LeanKey** (by path deps or copying):
- `leankey-proto` framing (COBS(postcard ‖ CRC-32) ‖ 0x00, a 64 KiB cap, request ids,
  version check)
- the `xous/` process skeleton (`leankey-usb`, the IPC patterns, the `XousOwc` client,
  `leankey-owc-emu`)
- `leankey-core`'s block-reservation pattern for the counter (§6.7)
- the hosted-mode demo harness (`scripts/demo-xous.sh`: power on/off, log tails, PASS
  assertions)

### 6.2 Wire protocol (host ↔ device), `witness-proto` v1
Same framing as LeanKey. Messages are postcard-encoded.

```rust
enum Request {
    Hello,                                   // → Info { protocol, address, anchor_level, tip }
    GetAddress,                              // → Address { eoa: [u8;20] }
    SetAnchor { anchor: AnchorInit },        // L0: oracle pubkey; L1: checkpoint root.
                                             //     Needs a button press on the device.
    Sign { bundle: ProofBundle, intent: Intent }, // blocks until the user acts on the device
}
enum Intent {
    Account { tx: TxEip1559 },               // EOA delegated to WitnessAccount
    Delegate7702 { tx: TxEip7702 },          // a type-4 tx with an authorization list
    SafeTx { safe: Address, safe_tx: SafeTx, chain_id: u64 },  // device = one Safe owner
}
enum Response {
    Info{..}, Address{..},
    Signed { raw_tx: Vec<u8> }                         // Account / Delegate7702
          | SafeSignature { wrapped: SafeTx, sig: [u8;65] },
    Refused { code: RefusalCode, detail: String },     // the device decided
    Rejected,                                          // the user pressed "reject"
}
enum RefusalCode {
    BadHeader, StaleHeader, BadProof, MissingState, CodeHashMismatch,
    UnknownDelegatecall, DelegateNotAllowlisted, AuthChainIdZero,
    SafeInvariantChanged, AccountCodeChanged, PolicyViolation, ExecutionFailed,
    Unsupported, Malformed,
}
```

**Confirmation happens only on the device** (`witness-ui`). The host cannot send "approve".

### 6.3 The trust anchor (block headers)

| Level | How the device trusts a header | Status |
| --- | --- | --- |
| **L0 (MVP)** | The header comes with a signature from a **header oracle** key. The key is pinned at `SetAnchor` time and approved on the device. The oracle is a separate service (`witness-oracle`) that reads the devnet's node. The **host, the RPC and the dApp are all untrusted.** Only the oracle is trusted, and only for headers, never for simulation results. | Required |
| **L1** | Sync-committee **BLS12-381** aggregate signature, verified on the device from a checkpoint root (weak subjectivity). Then a Merkle branch from the beacon block to the execution payload header. Kurtosis devnet with a light-client-serving CL. | Stretch S2 |

**At both levels:**
- `header.number` must be **≥** the device's stored tip. The counter enforces this
  (§6.7).
- `header.number` must be **≤** tip + `MAX_FORWARD` (default 10 000). This bounds
  counter wear.

The README says it in one line: *"L0 trusts a header oracle; L1 removes it."*

### 6.4 ProofBundle

```rust
struct ProofBundle {
    version: u16,
    header_rlp: Vec<u8>,            // execution header; hash = keccak(rlp)
    header_auth: HeaderAuth,        // L0: oracle sig over (chain_id, number, hash)
                                    // L1: LightClientUpdate + execution branch
    accounts: Vec<AccountProof>,    // eth_getProof: address, nonce, balance, storageHash,
                                    //   codeHash, accountProof nodes
    storage: Vec<StorageProof>,     // address, slot, value, proof nodes (against storageHash)
    codes: Vec<Vec<u8>>,            // bytecode; keccak(code) must equal a proven codeHash
}
```

**How the host builds it** (`witness-host`):
1. Run `debug_traceCall` with `prestateTracer` on the *wrapped* transaction. This gives
   the set of touched accounts and slots.
2. `eth_getProof(addr, slots, N)` for each account, and `eth_getCode` for each address.
3. `debug_getRawHeader(N)`, or the RLP-encoded `eth_getBlockByNumber`.
4. Get the oracle signature.

**Size target:** the demo transactions must fit in one 64 KiB frame. If one doesn't,
raise the cap or chunk the bundle, and record the measured sizes.

### 6.5 `witness-verify`: verify, then execute
1. **Header.** Check `header_auth` (L0 or L1). Read `state_root`, `number`,
   `timestamp`, `base_fee` and `gas_limit` from the header RLP.
   - Ask the signer whether `number ≥ tip`. The verify process can **read** the tip;
     only the signer writes it.
2. **Accounts.** Verify each `accountProof` against `state_root`. An absent account
   needs a valid **exclusion** proof.
3. **Storage.** Verify each storage proof against its account's `storageHash`. Absent
   slots need valid exclusion proofs (value 0).
4. **Code.** Check every code blob against its proven `codeHash`.
5. **Build the state database.** It is a `ProvenDb` that implements revm's `Database`:
   - `basic(addr)`, `storage(addr, slot)` and `code_by_hash(h)` return **only proven
     data**.
   - Anything else returns `Err(MissingState{addr, slot?})`, which becomes refusal
     `MissingState`. This is the **fail-closed** rule.
   - `block_hash(n)` returns `Err` (not supported in v1).
6. **Execute.** The block environment is `number = N+1`, `timestamp = N.ts + 12`,
   basefee from N's EIP-1559 rule, and `prevrandao` = N's mixHash.
   - Execute the **wrapped** transaction (with the lock), using an Inspector.
   - If the wrapped transaction reverts in simulation, the bounds are already violated
     at block N, so refuse.
7. **Extract effects** with the Inspector (§6.6), then propose bounds (§6.8).
8. **Send to the signer:** `{effects, bounds, digest}`. The `digest` is the hash of the
   unwrapped intent. The signer independently re-derives the wrapped transaction from
   the intent and the bounds, and checks that it matches what was simulated.

### 6.6 Effects (what the screen shows)

| Effect | How it's found |
| --- | --- |
| ETH deltas per tracked account | state diff (pre vs post) |
| ERC-20 `Transfer` / `Approval`, ERC-721/1155 `ApprovalForAll` | logs (topic0) |
| **Unlimited approval** (≥ 2^255) | Approval log value |
| **DELEGATECALL** (target, caller) | Inspector `call` with `CallScheme::DelegateCall` / `CallCode` |
| **Safe invariant change** | SSTORE on the Safe's slot 0 (singleton), slots 1–4 (modules, owners, ownerCount, threshold), the guard slot `keccak("guard_manager.guard.address")` or the fallback slot `keccak("fallback_manager.handler.address")`. **Verify these slot constants against the deployed Safe v1.4.1 in a test.** |
| **EIP-1967 impl/admin change** on any proxy | SSTORE to `0x3608…2bbc` (impl) / `0xb531…6103` (admin) |
| **Account code change** | delegation designator `0xef0100‖addr` written (7702), or code at the user's EOA changing |
| SELFDESTRUCT, CREATE/CREATE2 | Inspector |
| Calls into **upgradeable** code | the callee has a non-zero EIP-1967 impl slot in proven state → warning "can change after signing" |

### 6.7 The one-way counter
- **The problem:** block numbers grow fast, and a hardware counter has limited range and
  wear. So reuse LeanKey's **block reservation** pattern. The counter stores
  `ceil(tip / 2^k)`, a coarse block number (default k = 8). A MAC'd RRAM record holds
  the exact tip.
- **On boot:** the exact tip is rounded **up** to the counter's coarse value. This is the
  same rule that defeated the within-block RRAM rollback in LeanKey.
- **Order, as in EIP-8310 §4 (on accept):**
  1. check
  2. bump the counter if the coarse value grows
  3. persist the record
  4. sign
  5. release
- Check the real Baochip OWC capacity before S3. The hosted emulator has no limit.

### 6.8 The outcome lock

**WitnessAssert** (Solidity, `^0.8.24`, Cancun transient storage, stateless otherwise):
```solidity
struct Bounds {
  address account;                // whose outcome is locked
  AssetFloor[] floors;            // {token (0 = ETH), minDelta (int256)}: post >= pre + minDelta
  AllowanceCap[] caps;            // {token, spender, max}: post allowance <= max
  bytes32 codeHash;               // extcodehash(account) must equal this after (7702 designator incl.)
  SafeInv safe;                   // if account is a Safe: singleton, owners hash, threshold,
                                  // guard, fallback handler, modules hash must be unchanged
  uint64 deadline;                // block.timestamp <= deadline
}
function snapshot(Bounds calldata b) external;   // tstore pre-balances, keyed by (msg.sender, token)
function check(Bounds calldata b) external view; // reverts WitnessViolation(i) on any breach
```

**Path A: EIP-7702 account.**
- The user's EOA is delegated to **WitnessAccount**, which is on the device's codeHash
  allowlist.
- Every signed transaction is `to = self`, calling
  `execute(Call[] calls, Bounds b)`. WitnessAccount does:
  1. `require(msg.sender == address(this))`
  2. `assert.snapshot(b)`
  3. run the calls
  4. `assert.check(b)`
- The bounds sit in calldata, which the signature covers.

**Path B: Safe.**
- The device wraps the dApp's SafeTx into a SafeTx with `operation = DELEGATECALL`
  (operation 1) to **MultiSendCallOnly v1.4.1**, which is on the codeHash allowlist. The
  batch is `[assert.snapshot(b), original call, assert.check(b)]`.
- The owners sign the **wrapped** safeTxHash (EIP-712), so the lock is covered by the
  signatures. The host must collect the other owners' signatures on the same wrapped
  hash.
- If the original intent is itself a DELEGATECALL, that's a refusal unless the target is
  allowlisted. The Bybit transaction is refused at policy level, even before the lock.

**Bound defaults (policy):**
- **ETH and token floors:** `minDelta` = the simulated delta minus `slippage_bps` of the
  outflow (default 0, which is exact). Simulated *inflows* are not required unless
  `strict_inflow` is set.
- **Allowance caps:** cap = the simulated post-allowance. An unlimited approval is a
  red warning that needs a second confirmation.
- **Tracked tokens:** every token with a Transfer or Approval touching `account` in
  simulation, plus the device's configured watch list.
- **Code and Safe invariants:** must be equal unless the intent is an explicit,
  confirmed "upgrade" (out of scope for v1, which always refuses).

**Honest limits:**
- If the lock reverts, the user still pays gas.
- Assets outside the tracked set aren't protected by the lock.
- A contract can't read another contract's storage, so we lock **our own** outcomes,
  never a third-party proxy's internals.

### 6.9 Policy engine (inside `witness-signer`)
- **Refuse** a DELEGATECALL or CALLCODE from the user's account or Safe to anything not
  on the allowlist (`UnknownDelegatecall`).
- **7702 authorizations:**
  - Refuse `chain_id == 0` (`AuthChainIdZero`).
  - Refuse a delegate whose codeHash isn't allowlisted (`DelegateNotAllowlisted`). Say
    on screen: *"Under Hegotá/EIP-7851 (draft) this could become permanent."*
- **Refuse** a Safe invariant change (`SafeInvariantChanged`) and an account code change
  (`AccountCodeChanged`).
- **Warn, and require a second press,** for an unlimited approval, a call into
  upgradeable code, or a value above a threshold.
- **Allowlist:** codeHashes of WitnessAccount, WitnessAssert, MultiSendCallOnly v1.4.1
  and SafeL2 v1.4.1 for this devnet. It's a compiled-in table plus a setup file approved
  by a button press.

### 6.10 `witness-signer` and keys
- **The key:**
  - It's secp256k1 (k256) and is generated on the device (hosted mode: `getrandom`).
  - It's stored in the seed slot: the LeanKey `SeedSlot` file in hosted mode, the
    Baochip key store app-key in S3.
  - There is no export in v1. The demo funds a fresh address each run.
- **Rendering:** the signer renders the screen from the `Bounds` struct and the
  structured `Effects`. It never renders free text that the verify process produced.
- **Signing:**
  - EIP-1559 and type-4 (7702) transactions, including authorization tuples:
    `keccak(0x05 ‖ rlp([chain_id, address, nonce]))`.
  - Safe EIP-712 `safeTxHash` signatures (v = 27/28).

### 6.11 `witness-ui` (hosted mode)
- **Screen:** a Xous process that prints a bordered "screen" to its own log (a separate
  terminal pane in the video).
- **Buttons:** it reads button events from TCP `127.0.0.1:7721`: `approve`, `reject`,
  `approve2` (the second confirmation).
- **Disclosure:** the demo script presses the buttons automatically, and the README says
  so. A human presses them in the video.
- **On the Dabao (S3):** an SPI SSD1306/SH1106 OLED plus a GPIO button.

## 7. Threat model

**Assets:**
- the signing key
- the user's funds and approvals
- the integrity of the user's account code and Safe configuration

**Adversaries:**
- **H, the host:** controls the dApp, the UI, the RPC, the bundle, USB, timing, and the
  mempool ordering of its own transactions.
- **C, an on-chain attacker:** deploys contracts, upgrades proxies they control, and
  front-runs.
- **R, rollback:** replays old but genuine headers and bundles.

**Trusted:**
- the device firmware
- the header source (the L0 oracle; Ethereum consensus at L1)
- the allowlisted contracts (WitnessAssert, WitnessAccount, MultiSendCallOnly)

**Defenses:**

| Attack | Defense |
| --- | --- |
| Lies about state | MPT proofs against an authenticated header |
| Hides state | ProvenDb fails closed |
| Rollback | the counter and the stored tip |
| Changes state after signing (TOCTOU) | the outcome lock |
| Lies about the transaction | the device signs only the wrapped transaction it built and simulated |
| Malformed bundles that exploit the parser or EVM | MMU isolation: no key in `witness-verify` |

**Out of scope / limits (in the README):**
- untracked assets
- gas lost on a revert
- level L0 trusting the oracle
- hosted mode being process isolation, not hardware isolation
- simulation timestamp drift
- `BLOCKHASH` being unsupported
- side channels
- physical attacks (see MeshKey as future work)

## 8. Repo layout

```
witness/
  PRD.md  README.md  notes/STATUS.md
  Cargo.toml                    # host workspace (std)
  crates/
    witness-proto/              # messages + framing (reuse leankey-proto code)
    witness-core/               # header auth, MPT verify, ProvenDb, revm exec, Effects,
                                #   Bounds, policy. Pure Rust, no I/O. Most tests live here.
    witness-host/               # CLI: build bundles (alloy), talk to the device, broadcast
    witness-oracle/             # L0 header signer
    evil-rpc/                   # demo attacker JSON-RPC proxy (forge / omit / stale modes)
    blind-wallet/               # baseline signer that signs anything (for the "before" shots)
  xous/                         # Xous workspace (own Cargo.lock)
    witness-xous-api/  witness-usb/  witness-verify/  witness-signer/  witness-ui/  owc-emu/
  contracts/                    # Foundry
    src/WitnessAssert.sol  src/WitnessAccount.sol
    src/demo/BybitImpl.sol  src/demo/Sweeper7702.sol  src/demo/UpgradeableVault.sol
    src/demo/EvilVaultImpl.sol  src/demo/MockERC20.sol
    script/Deploy.s.sol  test/*.t.sol
  scripts/  setup.sh  devnet-up.sh  demo-witness.sh
  fixtures/                     # captured bundles from the devnet (no keys)
```

## 9. The demo: six attacks, each shown twice

**Setup:** `scripts/devnet-up.sh`.
- **Chain:** Anvil with `--hardfork prague` (7702 and transient storage), automine
  **off** (manual mining, so TOCTOU can be staged).
- **Contracts:** deploys Safe v1.4.1 (SafeL2, factory, MultiSendCallOnly),
  WitnessAssert, WitnessAccount and the demo contracts.
- **Accounts:**
  - **Victim Safe:** 2-of-3. Owners are the device plus two software "blind signers",
    like the Bybit signers. It's funded with 100 devnet ETH and 1M MockUSDC.
  - **Victim EOA:** the device's address, delegated to WitnessAccount, funded.
  - **Baseline copies:** the same setups with a blind-wallet key, used to show the loss.

| # | Attack | Blind wallet (baseline) | Witness |
| --- | --- | --- | --- |
| 1 | **Bybit:** the UI asks for "a USDC transfer" but sends `execTransaction(op=DELEGATECALL, to=BybitImpl)`, which writes Safe slot 0 and then sweeps | signed → slot 0 replaced → attacker drains ETH and USDC. **Assert:** Safe balance 0. | Screen: `⚠ DELEGATECALL to unknown 0x…` and `⚠ SAFE IMPLEMENTATION CHANGE 0xd9db…→0xBAD…`. Refused `UnknownDelegatecall`. **Assert:** Safe balance unchanged. |
| 2 | **7702 sweeper:** a "claim airdrop" dApp sends a type-4 tx delegating the EOA to Sweeper7702 (also tried with chain_id 0) | signed → code becomes Sweeper → drained | Refused `DelegateNotAllowlisted` / `AuthChainIdZero`, with the Hegotá line on screen |
| 3 | **Forged state:** evil-rpc rewrites `eth_getProof` (fake balance / fake code) to make a drain look harmless | (n/a: the blind wallet doesn't look) | Refused `BadProof` / `CodeHashMismatch` |
| 4 | **Hidden state:** evil-rpc drops a storage slot the tx reads | (n/a) | Refused `MissingState{addr, slot}` |
| 5 | **Stale view:** evil-rpc serves a genuine old header and bundle (block N−50) from before the attacker's contract was swapped | (n/a) | Refused `StaleHeader` (the counter/tip says ≥ N) |
| 6 | **TOCTOU:** the user deposits 10 ETH into UpgradeableVault (benign at N). The device simulates and signs. **Before mining,** the attacker upgrades the vault to EvilVaultImpl, which pulls the full balance. Then mine. | a simulation-only flow (Witness with the lock off) **showed benign**, signed, then lost everything. **Assert:** account balance ≈ 0. | Signed with the lock. Included, then **reverted** with `WitnessViolation(floor ETH)`. **Assert:** balance = before minus gas. |
| 7 | **Honest flow:** a USDC transfer from the Safe, and an ETH send from the EOA | — | Effects shown, approved, included. Balances change exactly as shown. |

`scripts/demo-witness.sh` runs all of these end to end, with PASS/FAIL assertions. It
exits non-zero if any assertion fails.

## 10. Milestones

Every box is ticked only with evidence, meaning the command and its output, written in
`notes/STATUS.md`.

| # | Milestone | Done when | Owner if split |
| --- | --- | --- | --- |
| **M0** | Repo, workspaces, devnet up, contracts deployed | `scripts/devnet-up.sh` prints deployed addresses; `forge test` is green | B |
| **M1** | `witness-core`: MPT and exclusion proofs, ProvenDb (fail-closed), revm exec, Effects Inspector | Unit tests on **real fixtures captured from Anvil**: valid proof OK; any flipped byte fails; a dropped slot gives `MissingState`; Bybit delegatecall and slot-0 write detected; 7702 designator detected | A |
| **M2** | Lock contracts: WitnessAssert, WitnessAccount, Safe wrapper | Foundry tests: a violated floor reverts, a violated cap reverts, a Safe invariant change reverts; the honest path passes | B |
| **M3** | `witness-host` + oracle + evil-rpc + blind-wallet | The host builds a bundle for each demo intent; `witness-core` accepts the honest ones and refuses evil-rpc's (a plain-Rust integration test) | B |
| **M4** | Policy + Bounds + signer logic in `witness-core` (still plain Rust) | Attacks 1–7 pass in-process (no Xous yet); a **differential test** shows revm-on-proven-state post-state = Anvil's actual post-state for the honest transactions | A |
| **M5** | Xous hosted mode: usb / verify / signer / ui / owc processes | `scripts/demo-witness.sh` runs attacks 1–7 through the real processes; all PASS; the verify process has no key file or handle (asserted) | A |
| **M6** | README, threat model, pitch, video | — | both |
| S1 | rv32 build and measurements | binary size, peak heap, ms per demo tx recorded | A |
| S2 | L1 BLS light client on Kurtosis | header accepted only with a valid aggregate sig; time recorded | A |
| S3 | Real Dabao + OLED + button | video of the screen | user + A |
| S4 | 8141 frames / 7851 + leanSig check | frames-devnet demo | A |
| S5 | Proof-bundle spec | `docs/proof-bundle.md` | B |

**Cut line for the deadline:** M0–M6 (with M5 required). Anything from S1 onward is a
bonus.

**Order:** M0 and M1 start in parallel. M2 and M3 run in parallel. M4 needs M1 to M3.
M5 needs M4.

## 11. Testing strategy
- **Fixtures:** captured from the live devnet by `witness-host capture <intent>` into
  `fixtures/`. Public data only; no keys.
- **Property tests:**
  - Random mutation of any proof node leads to refusal, never acceptance.
  - Random removal of any account, slot or code from an honest bundle gives
    `MissingState` or `BadProof`, never `Signed`.
- **Differential:** for the honest intents, the simulated post-state must equal the
  devnet's post-state after inclusion (balances, the touched slots, logs).
- **Lock:** Foundry fuzzing of the bounds (floors and caps at the edges: equal passes,
  one wei worse reverts).
- **End to end:** `demo-witness.sh` asserts every row in §9.

## 12. Risks

| Risk | Likelihood | Mitigation |
| --- | --- | --- |
| revm version conflicts with alloy or Plonky3 in one workspace | medium | keep `witness-core` free of leanSig; LeanKey crates only on the Xous side if at all |
| Anvil's `debug_traceCall` prestateTracer or `debug_getRawHeader` behaves differently | medium | test in M0; fall back to `eth_createAccessList` + `eth_getBlockByNumber` and RLP-encode the header ourselves (check the hash) |
| Bundle > 64 KiB | low/medium | raise the cap for witness-proto; record sizes |
| Safe slot constants wrong | low | a test reads them from the deployed Safe |
| Simulation ≠ inclusion (timestamp, basefee) | medium | the block env rule in §6.5; the lock covers what matters |
| Xous hosted processes: memory or IPC limits for big bundles | medium | lend_mut pages sized to the frame; test in M5 early with the largest fixture |
| Deadline | high | the cut line in §10; M4 already gives a full in-process demo if Xous integration slips |

## 13. Pitch (honest wording)
- **One line:** "Witness: the hardware wallet that proves what a transaction does, and
  makes the chain enforce it."
- **Framing:** "ERC-7730 made calldata readable. Transaction Check added a trusted
  simulation. Witness does the simulation **on the device, with proofs**, and closes
  TOCTOU with an on-chain lock. That's the next step that secure-element RAM couldn't
  take."
- **Hegotá:** "Under the planned EIP-7851, a bad delegation becomes permanent. Witness
  already refuses it. Its signer architecture comes from LeanKey, our post-quantum
  leanSig signer, so the same device can check that a migration installs *its own* PQ
  key."
- **Never say:** "first to sign outcomes", "STM32 can't", "zero trust" (at L0),
  "S+++".

## 14. Rules for agents
- **Networks:** local devnet or testnets only. **Never mainnet.**
- **Secrets:** no seeds, private keys, `.env` files or passphrases in git. Demo keys
  are generated at runtime into a gitignored `runtime/`.
- **Tests:** never weaken a check or a test to make something pass. Write down what's
  not done as clearly as what is.
- **Hardware:** no flashing, boot-chain change, lifecycle change or counter bump on the
  real board without asking the user first.
- **Commits:** commit only when asked. End the message with
  `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
- **Attack code:** attack code targets **only our own contracts and keys on our own
  devnet**. No tooling aimed at third-party contracts or real wallets.
- **Environment gotchas** (WSL builds, keeping LeanKey's `Cargo.lock`, the hosted-mode
  quirks): see `dibalo-ethereum-signer/notes/PIVOT-BRIEF.md` §8. Docker Desktop is
  installed, which matters for Kurtosis in S2.

## 15. Open questions (decide during the build; record each decision in STATUS)
1. Device as 1 of 3 Safe owners, or 1 of 1? (Default 2-of-3, to mirror Bybit.)
2. `slippage_bps` default: 0 (exact) or 50?
3. Should the lock also cap the **gas** the account can lose? (No in v1.)
4. Is the L0 oracle one key, or 2-of-3 oracles? (One key in v1; say so.)

## 16. References
- Ledger Transaction Check: https://www.ledger.com/blog-transaction-check
- Ledger Clear Signing / ERC-7730: https://developers.ledger.com/docs/clear-signing/overview
- Blockaid × Ledger: https://blockaid.io/blog/how-blockaid-helps-ledgers-transaction-check-mitigate-blind-signing-risks
- Simulation privacy: https://www.ledger.com/academy/series/n3xt/research-transaction-simulation-privacy-tradeoff
- Trust-minimized simulation with state proofs: https://ethresear.ch/t/trust-minimized-transaction-simulation-using-state-proofs/23857
- Stacks post-conditions: https://docs.stacks.co/post-conditions/overview
- EIP-7906 (assertions): https://eips.ethereum.org/EIPS/eip-7906
- Phylax credible-std: https://phylaxsystems.github.io/credible-std
- EIP-7702: https://ethereum.org/en/roadmap/pectra/7702/
- EIP-7851 (draft): https://eips.ethereum.org/EIPS/eip-7851
- EIP-8141 (draft) and frames-devnet: https://eips.ethereum.org/EIPS/eip-8141, https://notes.ethereum.org/@ethpandaops/frames-devnet-0
- Hegotá: https://ethereum.org/roadmap/hegota/
- Baochip-1x: https://www.bunniestudios.com/blog/2026/baochip-1x-a-mostly-open-22nm-soc-for-high-assurance-applications/
