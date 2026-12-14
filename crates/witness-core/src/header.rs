//! Header authentication.
//!
//! * L0: a pinned header-oracle key signs (chain id, number, hash).
//! * L1: the Ethereum sync committee signs the beacon chain, which commits to the
//!   execution block hash ([`crate::lightclient`]). A device with an L1 anchor accepts
//!   nothing else.

#[allow(unused_imports)]
use crate::prelude::*;

use crate::bundle::SignedHead;
use crate::refusal::{Refusal, RefusalCode};
use alloy_consensus::Header;
use alloy_primitives::{Address, B256, Signature, keccak256};
use alloy_rlp::Decodable;

pub const ORACLE_DOMAIN: &[u8] = b"WITNESS-ORACLE-V1";

pub fn oracle_digest(chain_id: u64, number: u64, hash: B256) -> B256 {
    let mut m = Vec::with_capacity(ORACLE_DOMAIN.len() + 8 + 8 + 32);
    m.extend_from_slice(ORACLE_DOMAIN);
    m.extend_from_slice(&chain_id.to_be_bytes());
    m.extend_from_slice(&number.to_be_bytes());
    m.extend_from_slice(hash.as_slice());
    keccak256(m)
}

/// A header the device has authenticated.
#[derive(Clone, Debug)]
pub struct VerifiedHead {
    pub header: Header,
    pub hash: B256,
    pub chain_id: u64,
    /// How it was authenticated (shown on the screen).
    pub anchor: String,
}

/// Authenticate the bundle's head the way this device is configured to.
pub fn verify_head_cfg(head: &SignedHead, cfg: &crate::policy::DeviceConfig) -> Result<VerifiedHead, Refusal> {
    let Some(anchor) = &cfg.l1 else { return verify_head(head, cfg.oracle, cfg.chain_id) };
    if head.chain_id != cfg.chain_id {
        return Err(Refusal::new(
            RefusalCode::BadHeader,
            format!("chain id {} but device is on {}", head.chain_id, cfg.chain_id),
        ));
    }
    let l1 = head.l1.as_ref().ok_or_else(|| {
        Refusal::new(RefusalCode::BadHeader, "this device accepts only sync-committee (L1) headers; no L1 proof given")
    })?;
    let ve = crate::lightclient::verify_l1_head(anchor, l1)?;
    let (header, hash) = decode_header(&head.header_rlp)?;
    if hash != ve.block_hash || header.number != ve.number || header.state_root != ve.state_root {
        return Err(Refusal::new(
            RefusalCode::BadHeader,
            format!("header {hash} is not the finalized block {} the sync committee signed", ve.block_hash),
        ));
    }
    let anchor = format!("L1: finalized, signed by {}/{} of the sync committee", ve.participants, anchor.committee.len());
    Ok(VerifiedHead { header, hash, chain_id: cfg.chain_id, anchor })
}

pub fn decode_header(rlp: &[u8]) -> Result<(Header, B256), Refusal> {
    let mut buf = rlp;
    let header = Header::decode(&mut buf)
        .map_err(|e| Refusal::new(RefusalCode::BadHeader, format!("header rlp: {e}")))?;
    if !buf.is_empty() {
        return Err(Refusal::new(RefusalCode::BadHeader, "trailing bytes after header"));
    }
    Ok((header, keccak256(rlp)))
}

pub fn verify_head(head: &SignedHead, oracle: Address, chain_id: u64) -> Result<VerifiedHead, Refusal> {
    if head.chain_id != chain_id {
        return Err(Refusal::new(
            RefusalCode::BadHeader,
            format!("chain id {} but device is on {}", head.chain_id, chain_id),
        ));
    }
    let (header, hash) = decode_header(&head.header_rlp)?;
    let sig = Signature::try_from(head.oracle_sig.as_ref())
        .map_err(|e| Refusal::new(RefusalCode::BadHeader, format!("oracle signature: {e}")))?;
    let digest = oracle_digest(chain_id, header.number, hash);
    let signer = sig
        .recover_address_from_prehash(&digest)
        .map_err(|e| Refusal::new(RefusalCode::BadHeader, format!("oracle signature: {e}")))?;
    if signer != oracle {
        return Err(Refusal::new(
            RefusalCode::BadHeader,
            format!("header signed by {signer}, not the pinned oracle {oracle}"),
        ));
    }
    Ok(VerifiedHead { header, hash, chain_id, anchor: "L0: header oracle".into() })
}
