//! L1 header anchor: an Ethereum sync-committee light client on the device.
//!
//! Instead of trusting a header-oracle key (L0), the device checks the beacon chain's
//! own signatures. Provisioning pins one beacon block root (a weak-subjectivity
//! checkpoint the user gets from a source they trust). From it:
//!
//! 1. [`bootstrap`] checks the light-client bootstrap: the beacon header hashes to the
//!    pinned root, and the current sync committee (512 BLS keys) is in that header's
//!    state (SSZ Merkle branch). Every key is decompressed and subgroup-checked once,
//!    and stored on the device ([`L1Anchor`]).
//! 2. [`verify_l1_head`] checks each request's head: at least 2/3 of the committee
//!    signed the attested beacon header (one aggregate BLS signature, checked with a
//!    pairing), the finalized header is in the attested state (finality branch), and the
//!    execution payload header is in the finalized block body (execution branch). The
//!    result is the finalized execution block's hash, number and state root, which the
//!    bundle's RLP header must match.
//!
//! Gindices follow the consensus specs for Electra and Fulu (state depth 6):
//! current_sync_committee 86, finalized root 169, and execution payload 25 in the block body.
//! Pre-Electra branch lengths (54 and 105) are accepted too.
//!
//! 3. [`rotate`] moves the anchor to the next period: a `LightClientUpdate` signed by
//!    2/3 of the current committee, whose finalized header is in the same period,
//!    proves the next committee in the attested state (gindex 87). Without it, heads
//!    signed in the next period are refused.
//!
//! The committee size comes from the network (512 on mainnet, 32 in the minimal
//! preset) and is fixed at bootstrap. Finalized heads only, so the device's view lags
//! the chain head by about two epochs.

#[allow(unused_imports)]
use crate::prelude::*;

use crate::refusal::{Refusal, RefusalCode};
use alloy_primitives::{Address, B256, Bytes, FixedBytes, U256};
use bls12_381::hash_to_curve::{ExpandMsgXmd, HashToCurve};
use bls12_381::{G1Affine, G1Projective, G2Affine, G2Prepared, G2Projective, Gt, multi_miller_loop};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Mainnet `SYNC_COMMITTEE_SIZE`; the minimal preset uses 32.
pub const SYNC_COMMITTEE_SIZE: usize = 512;
const DOMAIN_SYNC_COMMITTEE: [u8; 4] = [7, 0, 0, 0];
const BLS_DST: &[u8] = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";

fn bad(msg: impl Into<String>) -> Refusal {
    Refusal::new(RefusalCode::BadHeader, msg.into())
}

// ------------------------------------------------------------------ SSZ

fn h(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut d = Sha256::new();
    d.update(a);
    d.update(b);
    d.finalize().into()
}

fn zero_hashes() -> [[u8; 32]; 12] {
    let mut z = [[0u8; 32]; 12];
    for i in 1..12 {
        z[i] = h(&z[i - 1], &z[i - 1]);
    }
    z
}

/// SSZ merkleize: pad `chunks` to `limit` (a power of two) leaves.
fn merkleize(chunks: &[[u8; 32]], limit: usize) -> [u8; 32] {
    let depth = limit.next_power_of_two().trailing_zeros() as usize;
    let z = zero_hashes();
    let mut layer: Vec<[u8; 32]> = chunks.to_vec();
    for d in 0..depth {
        if layer.len() % 2 == 1 {
            layer.push(z[d]);
        }
        layer = layer.chunks(2).map(|p| h(&p[0], &p[1])).collect();
    }
    layer.first().copied().unwrap_or(z[depth])
}

fn leaf_u64(v: u64) -> [u8; 32] {
    let mut c = [0u8; 32];
    c[..8].copy_from_slice(&v.to_le_bytes());
    c
}

fn leaf_bytes(b: &[u8]) -> [u8; 32] {
    let mut c = [0u8; 32];
    c[..b.len()].copy_from_slice(b);
    c
}

fn pack(b: &[u8]) -> Vec<[u8; 32]> {
    b.chunks(32).map(leaf_bytes).collect()
}

/// `is_valid_merkle_branch` from the consensus specs, with a generalized index.
pub fn branch_ok(leaf: [u8; 32], branch: &[B256], gindex: u64, root: B256) -> bool {
    let depth = 63 - gindex.leading_zeros() as usize;
    if branch.len() != depth {
        return false;
    }
    let index = gindex - (1 << depth);
    let mut v = leaf;
    for (i, b) in branch.iter().enumerate() {
        v = if (index >> i) & 1 == 1 { h(&b.0, &v) } else { h(&v, &b.0) };
    }
    v == root.0
}

// ------------------------------------------------------------------ types

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeaconHeader {
    pub slot: u64,
    pub proposer_index: u64,
    pub parent_root: B256,
    pub state_root: B256,
    pub body_root: B256,
}

impl BeaconHeader {
    pub fn root(&self) -> B256 {
        B256::from(merkleize(
            &[
                leaf_u64(self.slot),
                leaf_u64(self.proposer_index),
                self.parent_root.0,
                self.state_root.0,
                self.body_root.0,
            ],
            8,
        ))
    }
}

/// Deneb..Fulu `ExecutionPayloadHeader`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecHeader {
    pub parent_hash: B256,
    pub fee_recipient: Address,
    pub state_root: B256,
    pub receipts_root: B256,
    pub logs_bloom: Bytes,
    pub prev_randao: B256,
    pub block_number: u64,
    pub gas_limit: u64,
    pub gas_used: u64,
    pub timestamp: u64,
    pub extra_data: Bytes,
    pub base_fee_per_gas: U256,
    pub block_hash: B256,
    pub transactions_root: B256,
    pub withdrawals_root: B256,
    pub blob_gas_used: u64,
    pub excess_blob_gas: u64,
}

impl ExecHeader {
    pub fn root(&self) -> Result<B256, Refusal> {
        if self.logs_bloom.len() != 256 || self.extra_data.len() > 32 {
            return Err(bad("malformed execution payload header"));
        }
        let extra = h(&merkleize(&pack(&self.extra_data), 1), &leaf_u64(self.extra_data.len() as u64));
        let fields = [
            self.parent_hash.0,
            leaf_bytes(self.fee_recipient.as_slice()),
            self.state_root.0,
            self.receipts_root.0,
            merkleize(&pack(&self.logs_bloom), 8),
            self.prev_randao.0,
            leaf_u64(self.block_number),
            leaf_u64(self.gas_limit),
            leaf_u64(self.gas_used),
            leaf_u64(self.timestamp),
            extra,
            self.base_fee_per_gas.to_le_bytes::<32>(),
            self.block_hash.0,
            self.transactions_root.0,
            self.withdrawals_root.0,
            leaf_u64(self.blob_gas_used),
            leaf_u64(self.excess_blob_gas),
        ];
        Ok(B256::from(merkleize(&fields, 32)))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LcHeader {
    pub beacon: BeaconHeader,
    pub execution: ExecHeader,
    pub execution_branch: Vec<B256>,
}

impl LcHeader {
    /// The execution payload header is in this beacon block's body.
    fn check_execution(&self) -> Result<(), Refusal> {
        if !branch_ok(self.execution.root()?.0, &self.execution_branch, 25, self.beacon.body_root) {
            return Err(bad(format!("execution payload not in beacon block at slot {}", self.beacon.slot)));
        }
        Ok(())
    }
}

/// `LightClientBootstrap`, as served by `/eth/v1/beacon/light_client/bootstrap/{root}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bootstrap {
    pub header: LcHeader,
    pub pubkeys: Vec<FixedBytes<48>>,
    pub aggregate_pubkey: FixedBytes<48>,
    pub committee_branch: Vec<B256>,
}

/// What a bundle carries instead of an oracle signature: a light-client finality update.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct L1Head {
    pub attested: LcHeader,
    pub finalized: LcHeader,
    pub finality_branch: Vec<B256>,
    /// One bit per committee member, little-endian bit order (SSZ Bitvector).
    pub sync_bits: Bytes,
    pub sync_signature: FixedBytes<96>,
    pub signature_slot: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fork {
    pub epoch: u64,
    pub version: FixedBytes<4>,
}

/// The device's provisioned L1 trust: network identity plus one period's sync committee.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct L1Anchor {
    pub genesis_validators_root: B256,
    pub forks: Vec<Fork>,
    pub slots_per_epoch: u64,
    pub epochs_per_period: u64,
    /// The checkpoint the user pinned (shown on the provisioning screen).
    pub checkpoint: B256,
    pub period: u64,
    pub committee_root: B256,
    /// Uncompressed G1 points (96 bytes each), already subgroup-checked at bootstrap.
    pub committee: Vec<Bytes>,
}

/// `LightClientUpdate`: a signed head that also carries the next period's committee,
/// as served by `/eth/v1/beacon/light_client/updates`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitteeUpdate {
    pub head: L1Head,
    pub next_pubkeys: Vec<FixedBytes<48>>,
    pub next_aggregate_pubkey: FixedBytes<48>,
    pub next_committee_branch: Vec<B256>,
}

/// The finalized execution block a valid [`L1Head`] vouches for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedExec {
    pub block_hash: B256,
    pub number: u64,
    pub state_root: B256,
    pub timestamp: u64,
    pub beacon_slot: u64,
    pub participants: usize,
}

fn committee_root(pubkeys: &[FixedBytes<48>], aggregate: &FixedBytes<48>) -> B256 {
    let key_root = |k: &FixedBytes<48>| h(&leaf_bytes(&k[..32]), &leaf_bytes(&k[32..]));
    let keys: Vec<[u8; 32]> = pubkeys.iter().map(key_root).collect();
    B256::from(h(&merkleize(&keys, pubkeys.len()), &key_root(aggregate)))
}

/// Check a committee's size, decompress and subgroup-check every key (once, at
/// provisioning or rotation; per-request checks reuse the stored points).
fn load_committee(pubkeys: &[FixedBytes<48>], size: usize) -> Result<Vec<Bytes>, Refusal> {
    if pubkeys.len() != size || size == 0 || !size.is_power_of_two() || size % 8 != 0 {
        return Err(bad(format!("sync committee has {} keys, want {size}", pubkeys.len())));
    }
    let mut committee = Vec::with_capacity(size);
    for k in pubkeys {
        let p = Option::<G1Affine>::from(G1Affine::from_compressed(&k.0)).ok_or_else(|| bad("invalid committee key"))?;
        if bool::from(p.is_identity()) {
            return Err(bad("identity committee key"));
        }
        committee.push(Bytes::copy_from_slice(&p.to_uncompressed()));
    }
    Ok(committee)
}

/// Check a bootstrap against the pinned checkpoint and return the device's anchor.
pub fn bootstrap(
    checkpoint: B256,
    b: &Bootstrap,
    genesis_validators_root: B256,
    forks: Vec<Fork>,
    slots_per_epoch: u64,
    epochs_per_period: u64,
    committee_size: usize,
) -> Result<L1Anchor, Refusal> {
    if b.header.beacon.root() != checkpoint {
        return Err(bad("bootstrap header is not the pinned checkpoint"));
    }
    if b.pubkeys.len() != committee_size {
        return Err(bad(format!("sync committee has {} keys, want {committee_size}", b.pubkeys.len())));
    }
    let root = committee_root(&b.pubkeys, &b.aggregate_pubkey);
    let gindex = if b.committee_branch.len() == 6 { 86 } else { 54 };
    if !branch_ok(root.0, &b.committee_branch, gindex, b.header.beacon.state_root) {
        return Err(bad("sync committee not in the checkpoint state"));
    }
    b.header.check_execution()?;
    let committee = load_committee(&b.pubkeys, committee_size)?;
    let period = b.header.beacon.slot / slots_per_epoch / epochs_per_period;
    Ok(L1Anchor {
        genesis_validators_root,
        forks,
        slots_per_epoch,
        epochs_per_period,
        checkpoint,
        period,
        committee_root: root,
        committee,
    })
}

fn fork_version(a: &L1Anchor, epoch: u64) -> Result<[u8; 4], Refusal> {
    a.forks
        .iter()
        .filter(|f| f.epoch <= epoch)
        .max_by_key(|f| f.epoch)
        .map(|f| f.version.0)
        .ok_or_else(|| bad("no fork version for this epoch"))
}

/// `compute_domain(DOMAIN_SYNC_COMMITTEE, fork_version, genesis_validators_root)`.
fn domain(version: [u8; 4], gvr: B256) -> [u8; 32] {
    let fork_data_root = h(&leaf_bytes(&version), &gvr.0);
    let mut d = [0u8; 32];
    d[..4].copy_from_slice(&DOMAIN_SYNC_COMMITTEE);
    d[4..].copy_from_slice(&fork_data_root[..28]);
    d
}

/// BLS `FastAggregateVerify` over already-validated keys: e(Σpk, H(m)) == e(g1, σ).
fn fast_aggregate_verify(keys: &[G1Affine], msg: &[u8; 32], sig: &[u8; 96]) -> bool {
    let Some(sig) = Option::<G2Affine>::from(G2Affine::from_compressed(sig)) else { return false };
    let mut agg = G1Projective::identity();
    for k in keys {
        agg += k;
    }
    let hm = <G2Projective as HashToCurve<ExpandMsgXmd<Sha256>>>::hash_to_curve(msg, BLS_DST);
    let lhs = G1Affine::from(agg);
    let ok = multi_miller_loop(&[
        (&lhs, &G2Prepared::from(G2Affine::from(hm))),
        (&-G1Affine::generator(), &G2Prepared::from(sig)),
    ])
    .final_exponentiation();
    ok == Gt::identity()
}

/// Verify a finality update against the anchor; returns the finalized execution block.
pub fn verify_l1_head(a: &L1Anchor, u: &L1Head) -> Result<VerifiedExec, Refusal> {
    let n = a.committee.len();
    if n == 0 || n % 8 != 0 || u.sync_bits.len() != n / 8 {
        return Err(bad("malformed sync aggregate"));
    }
    let participants: Vec<usize> = (0..n).filter(|i| u.sync_bits[i / 8] >> (i % 8) & 1 == 1).collect();
    if participants.len() * 3 < n * 2 {
        return Err(bad(format!("only {}/{n} of the sync committee signed (need 2/3)", participants.len())));
    }
    let period = |slot: u64| slot / a.slots_per_epoch / a.epochs_per_period;
    if period(u.signature_slot) != a.period {
        return Err(bad(format!(
            "signature from sync-committee period {}, device holds period {} (needs the next committee)",
            period(u.signature_slot),
            a.period
        )));
    }
    if !(u.signature_slot > u.attested.beacon.slot && u.attested.beacon.slot >= u.finalized.beacon.slot) {
        return Err(bad("slots out of order"));
    }
    let fin_gindex = if u.finality_branch.len() == 7 { 169 } else { 105 };
    if !branch_ok(u.finalized.beacon.root().0, &u.finality_branch, fin_gindex, u.attested.beacon.state_root) {
        return Err(bad("finalized header not in the attested state"));
    }
    u.finalized.check_execution()?;

    let epoch = u.signature_slot.saturating_sub(1) / a.slots_per_epoch;
    let signing_root = h(&u.attested.beacon.root().0, &domain(fork_version(a, epoch)?, a.genesis_validators_root));
    let keys: Vec<G1Affine> = participants
        .iter()
        .map(|&i| {
            let b: [u8; 96] = a.committee[i][..].try_into().map_err(|_| bad("bad stored key"))?;
            Option::<G1Affine>::from(G1Affine::from_uncompressed_unchecked(&b)).ok_or_else(|| bad("bad stored key"))
        })
        .collect::<Result<_, _>>()?;
    if !fast_aggregate_verify(&keys, &signing_root, &u.sync_signature.0) {
        return Err(bad("sync committee signature does not verify"));
    }
    let e = &u.finalized.execution;
    Ok(VerifiedExec {
        block_hash: e.block_hash,
        number: e.block_number,
        state_root: e.state_root,
        timestamp: e.timestamp,
        beacon_slot: u.finalized.beacon.slot,
        participants: participants.len(),
    })
}

/// Move the anchor to the next sync-committee period. The update must be signed by
/// 2/3 of the CURRENT committee (checked exactly like a request head), its attested and
/// finalized headers must both be in the current period (so the next committee is
/// finalized information), and the next committee must be in the attested state.
pub fn rotate(a: &L1Anchor, u: &CommitteeUpdate) -> Result<L1Anchor, Refusal> {
    verify_l1_head(a, &u.head)?;
    let period = |slot: u64| slot / a.slots_per_epoch / a.epochs_per_period;
    if period(u.head.attested.beacon.slot) != a.period || period(u.head.finalized.beacon.slot) != a.period {
        return Err(bad(format!(
            "next committee must come from a finalized header in period {} (attested slot {}, finalized slot {})",
            a.period, u.head.attested.beacon.slot, u.head.finalized.beacon.slot
        )));
    }
    let root = committee_root(&u.next_pubkeys, &u.next_aggregate_pubkey);
    let gindex = if u.next_committee_branch.len() == 6 { 87 } else { 55 };
    if !branch_ok(root.0, &u.next_committee_branch, gindex, u.head.attested.beacon.state_root) {
        return Err(bad("next sync committee not in the attested state"));
    }
    let committee = load_committee(&u.next_pubkeys, a.committee.len())?;
    Ok(L1Anchor { period: a.period + 1, committee_root: root, committee, ..a.clone() })
}

#[cfg(test)]
mod tests {
    use super::*;
    use bls12_381::Scalar;

    #[test]
    fn zero_hash_and_branch_basics() {
        let z = zero_hashes();
        assert_eq!(merkleize(&[], 4), z[2]);
        // a 4-leaf tree: leaf 2 (gindex 6) with branch [leaf3, h(leaf0,leaf1)]
        let l: Vec<[u8; 32]> = (0..4u8).map(|i| [i; 32]).collect();
        let root = B256::from(merkleize(&l, 4));
        let br = [B256::from(l[3]), B256::from(h(&l[0], &l[1]))];
        assert!(branch_ok(l[2], &br, 6, root));
        assert!(!branch_ok(l[2], &br, 7, root));
        assert!(!branch_ok(l[3], &br, 6, root));
    }

    #[test]
    fn bls_aggregate_verify_accepts_valid_and_rejects_tampered() {
        let msg = [9u8; 32];
        let hm = <G2Projective as HashToCurve<ExpandMsgXmd<Sha256>>>::hash_to_curve(msg, BLS_DST);
        let sks: Vec<Scalar> = (1..=5u64).map(Scalar::from).collect();
        let pks: Vec<G1Affine> = sks.iter().map(|s| G1Affine::from(G1Affine::generator() * s)).collect();
        let sig = sks.iter().fold(G2Projective::identity(), |acc, s| acc + hm * s);
        let sig = G2Affine::from(sig).to_compressed();
        assert!(fast_aggregate_verify(&pks, &msg, &sig));
        assert!(!fast_aggregate_verify(&pks[..4], &msg, &sig), "one signer missing");
        assert!(!fast_aggregate_verify(&pks, &[8u8; 32], &sig), "other message");
        let mut bad_sig = sig;
        bad_sig[40] ^= 1;
        assert!(!fast_aggregate_verify(&pks, &msg, &bad_sig), "flipped signature bit");
    }
}
