//! L0 header oracle: its own key, reads the node directly (not through the host's RPC
//! path), and signs only the current head. Replaced by on-device sync-committee
//! verification at L1.

use crate::rpc::Rpc;
use alloy_primitives::{Address, B256, Bytes};
use alloy_signer::SignerSync;
use alloy_signer_local::PrivateKeySigner;
use anyhow::{Result, bail};
use serde_json::json;
use witness_core::bundle::SignedHead;
use witness_core::header::oracle_digest;

pub struct Oracle {
    key: PrivateKeySigner,
    rpc: Rpc,
    chain_id: u64,
}

impl Oracle {
    pub fn new(key: PrivateKeySigner, node_url: &str, chain_id: u64) -> Self {
        Oracle { key, rpc: Rpc::new(node_url), chain_id }
    }

    pub fn address(&self) -> Address {
        self.key.address()
    }

    /// Sign the node's latest header.
    pub fn signed_head(&self) -> Result<SignedHead> {
        let v = self.rpc.call("eth_getBlockByNumber", json!(["latest", false]))?;
        let rpc_header: alloy_rpc_types_eth::Header = serde_json::from_value(v)?;
        let header = rpc_header.inner;
        let hash = header.hash_slow();
        if hash != rpc_header.hash {
            bail!("re-encoded header hash {hash} != node's {}", rpc_header.hash);
        }
        let rlp: Bytes = alloy_rlp::encode(&header).into();
        let sig = self.key.sign_hash_sync(&oracle_digest(self.chain_id, header.number, hash))?;
        Ok(SignedHead { chain_id: self.chain_id, header_rlp: rlp, oracle_sig: Bytes::from(sig.as_bytes().to_vec()), l1: None })
    }
}

pub fn head_number(h: &SignedHead) -> u64 {
    witness_core::header::decode_header(&h.header_rlp).map(|(hd, _)| hd.number).unwrap_or(0)
}

pub fn head_hash(h: &SignedHead) -> B256 {
    witness_core::header::decode_header(&h.header_rlp).map(|(_, x)| x).unwrap_or_default()
}
