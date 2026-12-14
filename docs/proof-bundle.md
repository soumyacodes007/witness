# Witness proof bundle, v1

Status: implemented (`witness-core` and `witness-proto` v1), tested on captured devnet
fixtures. This document describes the format and the verification rules a device must
follow. The reference code is `crates/witness-core/src/{bundle,header,lightclient,proofs,db}.rs`.

## 1. Purpose

A hardware wallet cannot run an Ethereum node, and it must not trust the host that
runs one. A **proof bundle** is everything a device needs to execute one transaction
against real chain state without trusting the host:

- an **authenticated block header**
- **Merkle-Patricia proofs** for every account and storage slot the transaction reads
- the **bytecode** of every contract it runs

The device verifies the bundle, executes against **only** what was proven, and refuses
the moment execution reads anything else.

The host is fully untrusted. It may:
- drop, reorder, forge or replay any part of the bundle
- send an old head
- leave out state

None of that can make the device accept a false view of state. The worst it can do is
make the device refuse.

## 2. Encoding

The data model is serde, and it has two encodings:

| Where | Encoding |
| --- | --- |
| Host to device (USB/serial/TCP) | **postcard**, inside a `witness-proto` frame: `COBS(postcard(Envelope) ‖ crc32_le) ‖ 0x00`. `Envelope = {version: u16 = 2, id: u32, body}` (v2 added `RotateL1`; a v1 peer's frames are rejected with `Version`). The device reads at most 512 KiB per frame. |
| Fixtures, debugging | JSON. Fixed-size byte types are `0x` hex, `U256` is hex, `u64` is a number. |

postcard does not describe itself, so **field order is part of the format** and is
exactly the order listed below. Optional fields are `Option<T>` (a tag byte, then the
value). A device must reject trailing bytes and any version other than 1.

## 3. Structures

```text
ProofBundle {
  version:  u16                 // = 1
  head:     SignedHead
  accounts: Vec<AccountProof>   // at most one per address
  codes:    Vec<Bytes>          // bytecode blobs
}

SignedHead {
  chain_id:   u64
  header_rlp: Bytes             // RLP of the execution block header; keccak = block hash
  oracle_sig: Bytes             // L0: 65-byte secp256k1 r‖s‖v (empty at L1)
  l1:         Option<L1Head>    // L1: sync-committee finality update (absent at L0)
}

AccountProof {                  // eth_getProof, reshaped
  address:      Address
  nonce:        u64
  balance:      U256
  storage_root: B256
  code_hash:    B256
  proof:        Vec<Bytes>      // account trie nodes, root first
  storage:      Vec<StorageProof>
}

StorageProof {
  slot:  B256                   // the raw slot, not its hash
  value: U256
  proof: Vec<Bytes>             // storage trie nodes, root first
}

L1Head {                        // /eth/v1/beacon/light_client/finality_update
  attested:        LcHeader
  finalized:       LcHeader
  finality_branch: Vec<B256>    // 7 nodes (Electra+), 6 before
  sync_bits:       Bytes        // 64 bytes: Bitvector[512], bit i = byte i/8, bit i%8
  sync_signature:  [u8; 96]     // compressed BLS G2
  signature_slot:  u64
}

LcHeader {
  beacon:           BeaconBlockHeader {slot, proposer_index, parent_root, state_root, body_root}
  execution:        ExecutionPayloadHeader (Deneb–Fulu, 17 fields, see §5.2)
  execution_branch: Vec<B256>   // 4 nodes
}
```

The device's own configuration (provisioned once, confirmed on its screen) pins the
trust anchor:
- **L0:** `chain_id` and the header-oracle address.
- **L1:** an `L1Anchor`, which holds:
  - `genesis_validators_root`
  - the fork schedule
  - `SLOTS_PER_EPOCH` and `EPOCHS_PER_SYNC_COMMITTEE_PERIOD`
  - the pinned checkpoint root
  - the sync-committee period
  - the committee root
  - the 512 committee keys (uncompressed, already checked)

## 4. Verification, in order

The device runs these steps in order. It stops at the first failure and refuses with
the code shown. Nothing that comes later is reached.

1. **Version.** If `version != 1`, refuse with `Malformed`.
2. **Head authentication** (§5). If it fails, refuse with `BadHeader`. The header must
   RLP-decode with no trailing bytes, and its hash is `keccak(header_rlp)`.
3. **Freshness.** If `header.number < tip`, refuse with `StaleHeader`. The *tip* is the
   highest block the device has accepted before. It lives in a hardware one-way counter
   (`tip >> shift`) plus a MAC'd record. After the user approves, and before signing,
   the device advances the tip in this order: counter, then record, then sign.
4. **Accounts** (§6.1), against `header.state_root`. A bad proof is `BadProof`; a
   duplicate address is `Malformed`.
5. **Storage** (§6.2), against each account's proven `storage_root`. A bad proof is
   `BadProof`; a duplicate slot is `Malformed`.
6. **Code.** Each blob's `keccak` must equal the `code_hash` of some proven, existing
   account; otherwise refuse with `CodeHashMismatch`.
7. **Execution on proven state only** (§7). Any read outside what was proven is
   `MissingState`.

## 5. Head authentication

### 5.1 L0: header oracle

```text
digest = keccak("WITNESS-ORACLE-V1" ‖ be64(chain_id) ‖ be64(number) ‖ block_hash)
ecrecover(digest, oracle_sig) == pinned oracle address
```

`chain_id` must equal the device's. L0 trusts the oracle key, and the device says so on
its screen ("L0: header oracle").

### 5.2 L1: sync committee (Ethereum light client)

When the device has an `L1Anchor`, it **does not accept L0 heads**: `l1` must be
present, and `oracle_sig` is ignored.

**Provisioning** (once). The user pins a beacon block root `cp`: a weak-subjectivity
checkpoint, taken from a source they trust. The host supplies the
`LightClientBootstrap` for `cp`. The device checks:
- `hash_tree_root(bootstrap.header.beacon) == cp`
- the N keys (N = `SYNC_COMMITTEE_SIZE`: 512 on mainnet, 32 in the minimal preset)
  plus the aggregate key form a `SyncCommittee` whose root lies at gindex
  **86** of `beacon.state_root` (Electra and later, branch length 6; gindex 54 before
  Electra)
- the execution branch (below)
- every key **decompresses, is in the G1 subgroup, and is not the identity**

The keys are then stored uncompressed, so later loads skip decompression and the
subgroup check.

**Per request:**
1. **Participation.** `popcount(sync_bits) * 3 >= N * 2`: at least 2/3 must have
   signed. This is stricter than the spec's minimum of 1, on purpose.
2. **Period.** `signature_slot / SLOTS_PER_EPOCH / EPOCHS_PER_SYNC_COMMITTEE_PERIOD`
   must equal the anchor's period.
3. **Slot order.** `signature_slot > attested.slot >= finalized.slot`.
4. **Finality.** `hash_tree_root(finalized.beacon)` lies at gindex **169** of
   `attested.beacon.state_root` (gindex 105 before Electra).
5. **Execution.** `hash_tree_root(finalized.execution)` lies at gindex **25** of
   `finalized.beacon.body_root`.
6. **Signature.**
   - `fork_version` is the version for epoch `(signature_slot - 1) / SLOTS_PER_EPOCH`.
   - `domain = 0x07000000 ‖ hash_tree_root(ForkData{fork_version, genesis_validators_root})[0..28]`.
   - `signing_root = hash_tree_root(SigningData{hash_tree_root(attested.beacon), domain})`.
   - Check `FastAggregateVerify(participants, signing_root, sync_signature)` with the
     ciphersuite `BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_`, as one pairing check:
     `e(Σpk, H(m)) · e(−g1, σ) == 1`.
7. **Binding.** `keccak(header_rlp) == finalized.execution.block_hash`. The header's
   `number` and `state_root` must also equal the payload header's.

**`ExecutionPayloadHeader` hash tree root.** Merkleize these 17 field roots, padded
to 32 leaves:
1. `parent_hash`
2. `fee_recipient` (20 bytes, right-padded)
3. `state_root`
4. `receipts_root`
5. `logs_bloom` (256 bytes, merkleized as 8 chunks)
6. `prev_randao`
7. `block_number`
8. `gas_limit`
9. `gas_used`
10. `timestamp` (each `uint64` little-endian in 32 bytes)
11. `extra_data`: `ByteList[32]`, i.e. `mix_in_length(merkleize(chunks, 1), len)`
12. `base_fee_per_gas` (`uint256` little-endian)
13. `block_hash`
14. `transactions_root`
15. `withdrawals_root`
16. `blob_gas_used`
17. `excess_blob_gas`

Only finalized heads are accepted. The device therefore sees the chain about two
epochs late, but reorgs cannot touch its view.

**Limits.**
- **Rotation.** An anchor covers one committee period: 8192 slots, about 27 hours on
  mainnet. Before it ends, the host supplies a `CommitteeUpdate` (the beacon
  `LightClientUpdate`). The device moves to period P+1 only if all of these hold:
  - the update passes every check above against the current committee
  - its attested and finalized headers are both in period P
  - the next `SyncCommittee` root is at gindex 87 (55 before Electra) in the attested
    state

  It never takes an unfinalized next committee. On the wire it is the v2 frame message
  `Request::RotateL1 { update }`, answered by `Response::Rotated(Ok(period) | Err(refusal))`.
  On Xous the keyless `witness-verify` forwards the update unchecked; `witness-signer`
  runs the checks and writes the new anchor to its config (temp file, then rename)
  before it answers. No button press: like any light client, a valid update needs no
  user judgment, and an invalid one changes nothing.
- Gloas (ePBS) moves the execution payload out of the beacon block body. That fork
  would need a new execution gindex, which v1 does not have.

## 6. State proofs

These use `alloy_trie::proof::verify_proof(root, key, expected_value, nodes)`.

### 6.1 Accounts
- The key is `keccak(address)` as nibbles.
- If the claim is not empty, the expected value is
  `RLP([nonce, balance, storage_root, code_hash])`.
- An **empty claim** has nonce 0, balance 0, an empty or zero code hash, and an empty or
  zero storage root. For it, the device first tries inclusion of the empty account. If
  that fails, the proof must be a valid **exclusion** proof (`expected = None`), which
  proves the account does not exist.

### 6.2 Storage
- The key is `keccak(slot)`.
- If `value == 0`, the proof must be an **exclusion** proof, since zero slots are absent
  from the trie.
- Otherwise the expected value is `RLP(value)`.

### 6.3 Duplicates
A repeated address or slot is `Malformed`, because two claims could otherwise
contradict each other.

## 7. Executing on proven state (fail-closed)

The device's EVM database, `ProvenDb`, answers only from the verified set:

| EVM read | Answer |
| --- | --- |
| an account not in `accounts` | **MissingState(account)** |
| an account proven absent | non-existent (balance 0, no code) |
| the code of a proven account | its blob; if the blob is missing, **MissingState(code)** |
| a slot not proven | **MissingState(slot)** (a proven-absent account reads 0) |
| `BLOCKHASH(n)` | the head's hash if `n` is the head; otherwise **MissingState(blockhash)** |

There is no fallback to the host.

Simulation runs as block `N+1`, at `timestamp + 12`, with the head's gas limit,
coinbase and prev_randao, at gas price 0 (so balance deltas are pure value flows). The
spec is the device config's `spec`: PRAGUE by default, or OSAKA (adds the EIP-7825
per-transaction gas cap of 2^24).

**Hegota (EIP-7851, draft).** When the config has a `hegota` section, the device's EVM
also runs `SETSELFDELEGATE` (0xA7). The write of `0xef0101 || delegate` is deferred
to the end of the transaction and dropped if any enclosing frame reverted, so it shows
up as an effect (`delegation_changes`), not as a code change during execution. Code
blobs of the form `0xef0101 || addr` execute exactly like `0xef0100 || addr`.
(revm 43 panics on such blobs; the device maps them itself, so a bundle from a Hegota
chain cannot crash it.)

The only state not proven is the Safe cosigner approvals
(`approvedHashes[cosigner][safeTxHash] = 1`). These are explicit storage overrides,
listed on the screen, that stand for "the other owners sign this same hash".

## 8. Building a bundle (host)

The host runs **the same analysis code** as the device, against a recording database
that fetches state with `eth_getProof(address, slots, head.number)`. The recorder
keeps every account, slot and code blob the simulation touched, so the bundle is
exactly what the device will read. Anything missing will trigger `MissingState` on the
device; anything extra is ignored.

For an L1 head, the host fetches `/eth/v1/beacon/light_client/finality_update`, then
the execution header by `finalized.execution.block_hash`, and builds the proofs at that
block number. That requires an archive node or recent-state retention.

## 9. Sizes and cost (measured)

**Bundle sizes:**

| Bundle (devnet fixtures) | Accounts / slots / code blobs | JSON | postcard |
| --- | --- | --- | --- |
| ETH send (EOA via WitnessAccount) | 5 / 0 / 3 | 20 KiB | 10.5 KiB |
| Vault deposit | 7 / 4 / 6 | 31 KiB | 15.8 KiB |
| Safe USDC payment | 7 / 12 / 6 | 58 KiB | 29.6 KiB |
| Bybit DELEGATECALL (refused) | 5 / 6 / 4 | 40 KiB | 20.5 KiB |
| Hegota migration (EIP-7851) | 6 / 1 / 5 | 25 KiB | 11 KiB |

**RV32IMAC cost.** The full pipeline (header, proofs, revm, policy, wrapped tx) was
measured on the Baochip-1x ISA under QEMU with `-icount`, at L0:
- 15–26 M instructions per request
- peak heap 330–379 KiB
- stack 23 KiB

See `scripts/bench-rv32.sh`. At L1 the header check is the BLS sync-committee
signature (one multi-Miller loop plus a final exponentiation, `bls12_381` 0.8 without
assembly): **189 M instructions** with 512 keys and 164 M with 32, about 0.5–1.1 s at
350 MHz. The pairing dominates. The L0 oracle check is
11.7 M. The L1 bundle fixture is 56 KiB as postcard, but most of that is the
provisioned 512-key committee in the config; the per-request `L1Head` adds about 2 KiB.

## 10. Security notes

- **Replay** of a genuine old head is stopped by the tip, not by the bundle. A device
  without anti-rollback state can be shown the past.
- **Withholding state** can only cause a refusal, never a different result: every read
  is either proven or fatal.
- **Equivocation** inside a bundle (two claims about the same key) is refused as
  `Malformed`.
- **L0 vs L1.** At L0, a dishonest oracle can sign a false header. At L1, faking a
  header takes 2/3 of the sync committee, the same assumption every Ethereum light
  client makes.
- **Time-of-check vs time-of-use.** A valid bundle proves state at block N, not at
  inclusion. Witness closes that gap with the outcome lock (`WitnessAssert`), not with
  the bundle format.

## 11. Test vectors

`fixtures/*.json` are real bundles captured from the Anvil devnet with
`WITNESS_CAPTURE=fixtures scripts/demo-witness.sh`. They contain public chain data
only. Each holds `{label, cfg, device, tip, intent, bundle}`.

| Fixture | Expected outcome |
| --- | --- |
| `honest-eth-send`, `vault-deposit`, `honest-safe-usdc` | verify; a plan to sign |
| `bybit-safe-delegatecall` | verify; refused `UnknownDelegatecall` (Safe slot 0 changes) |
| any single flipped byte in any proof node | `BadProof` or a decode refusal, never sign (exhaustive test) |
| any removed account, slot or code blob | `MissingState`, `BadProof` or `CodeHashMismatch`, never sign (exhaustive test) |
| `hegota-migrate` | verify with EIP-7851 on; one `delegation_changes` entry; PERMANENT warning; a plan. Other PQ key or PQ code → `PermanentLockout`; unpinned migrator → `UnknownDelegatecall`; 7851 off → `ExecutionFailed` |
| `l1-*.json`, `l1-minimal-*.json` (Kurtosis CL devnet, 512 and 32 keys) | L1 head verifies, also under OSAKA; tampered signature, bits, state root, attested slot, finality branch or header refused `BadHeader` |
| `l1-minimal-rotation.json` | `rotate` moves the anchor one period and cannot be re-applied; a swapped or short next committee, another aggregate key, a bad next branch, a bad signature, low participation or a bad finality branch are refused |

**Cross-architecture vector.** For every fixture, `keccak(postcard(VerifiedWire))`
(the verify process's complete hand-off to the signer) is identical on x86-64 and
RV32IMAC. The expected values are in `bench/rv32/data/expected-x86.txt`.
