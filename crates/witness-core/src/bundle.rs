//! What the host sends: the signed block header, the state proofs, and the intent.

#[allow(unused_imports)]
use crate::prelude::*;

use alloy_primitives::{Address, B256, Bytes, U256};
use serde::{Deserialize, Serialize};

pub const BUNDLE_VERSION: u16 = 1;

/// A block header plus the L0 header-oracle signature over it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedHead {
    pub chain_id: u64,
    /// RLP of the execution header; its keccak is the block hash.
    pub header_rlp: Bytes,
    /// 65-byte secp256k1 signature (r ‖ s ‖ v) over [`crate::header::oracle_digest`].
    /// Ignored by a device provisioned with an L1 anchor.
    pub oracle_sig: Bytes,
    /// L1: a sync-committee finality update vouching for this header (see
    /// [`crate::lightclient`]). Required when the device has an L1 anchor.
    #[serde(default)]
    pub l1: Option<crate::lightclient::L1Head>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageProof {
    pub slot: B256,
    pub value: U256,
    pub proof: Vec<Bytes>,
}

/// `eth_getProof` output for one account, with the storage slots the transaction reads.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountProof {
    pub address: Address,
    pub nonce: u64,
    pub balance: U256,
    pub storage_root: B256,
    pub code_hash: B256,
    pub proof: Vec<Bytes>,
    pub storage: Vec<StorageProof>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofBundle {
    pub version: u16,
    pub head: SignedHead,
    pub accounts: Vec<AccountProof>,
    /// Bytecode blobs; each must hash to a proven `code_hash`.
    pub codes: Vec<Bytes>,
}

/// Fee and gas fields the host proposes. The device shows the max fee and may raise the
/// gas limit to fit the wrapped transaction.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fees {
    pub max_fee_per_gas: u128,
    pub max_priority_fee_per_gas: u128,
}

/// A Safe transaction as proposed by the dApp.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafeTxFields {
    pub to: Address,
    pub value: U256,
    pub data: Bytes,
    pub operation: u8,
    pub nonce: U256,
}

/// What the dApp asked for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Intent {
    /// A call from the device's own account (an EOA delegated to WitnessAccount).
    Account { nonce: u64, to: Address, value: U256, data: Bytes, fees: Fees },
    /// An EIP-7702 delegation of the device's account (type-4 transaction, self-sponsored).
    Delegate7702 { nonce: u64, auth_chain_id: u64, delegate: Address, fees: Fees },
    /// A Safe transaction; the device is one owner. `cosigners` are the other owners
    /// expected to sign the same hash (the simulation assumes they do).
    SafeTx { safe: Address, tx: SafeTxFields, cosigners: Vec<Address> },
}
