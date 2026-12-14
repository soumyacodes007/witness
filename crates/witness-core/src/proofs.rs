//! Merkle-Patricia proof verification: every account, slot and code blob the device will
//! use is checked against the authenticated state root. Anything else is unknown.

#[allow(unused_imports)]
use crate::prelude::*;

use crate::bundle::{AccountProof, ProofBundle};
use crate::refusal::{Refusal, RefusalCode};
use alloy_primitives::{Address, B256, Bytes, U256, keccak256};
use alloy_trie::{EMPTY_ROOT_HASH, KECCAK_EMPTY, Nibbles, TrieAccount, proof::verify_proof};
use alloc::collections::BTreeMap as HashMap;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProvenAccount {
    /// False when the bundle proved the account does not exist (exclusion proof).
    pub exists: bool,
    pub nonce: u64,
    pub balance: U256,
    pub code_hash: B256,
    pub storage_root: B256,
    /// Proven slots (absent value = proven zero).
    pub storage: HashMap<B256, U256>,
}

/// The only state the device's EVM may read.
#[derive(Clone, Debug, Default)]
pub struct ProvenState {
    pub accounts: HashMap<Address, ProvenAccount>,
    pub codes: HashMap<B256, Bytes>,
}

impl ProvenState {
    pub fn account(&self, a: &Address) -> Option<&ProvenAccount> {
        self.accounts.get(a)
    }
    pub fn slot(&self, a: &Address, slot: &B256) -> Option<U256> {
        self.accounts.get(a).and_then(|acc| {
            if !acc.exists { Some(U256::ZERO) } else { acc.storage.get(slot).copied() }
        })
    }
    pub fn code_of(&self, a: &Address) -> Option<&Bytes> {
        let acc = self.accounts.get(a)?;
        if !acc.exists || acc.code_hash == KECCAK_EMPTY {
            return None;
        }
        self.codes.get(&acc.code_hash)
    }
}

fn is_empty_claim(p: &AccountProof) -> bool {
    p.nonce == 0
        && p.balance.is_zero()
        && (p.code_hash == KECCAK_EMPTY || p.code_hash == B256::ZERO)
        && (p.storage_root == EMPTY_ROOT_HASH || p.storage_root == B256::ZERO)
}

fn bad(detail: String) -> Refusal {
    Refusal::new(RefusalCode::BadProof, detail)
}

pub fn verify_account(state_root: B256, p: &AccountProof) -> Result<ProvenAccount, Refusal> {
    let key = Nibbles::unpack(keccak256(p.address));
    let (exists, code_hash, storage_root) = if is_empty_claim(p) {
        // Either an existing empty account or a non-existent one; the proof decides.
        let acc = TrieAccount {
            nonce: 0,
            balance: U256::ZERO,
            storage_root: EMPTY_ROOT_HASH,
            code_hash: KECCAK_EMPTY,
        };
        if verify_proof(state_root, key, Some(alloy_rlp::encode(acc)), &p.proof).is_ok() {
            (true, KECCAK_EMPTY, EMPTY_ROOT_HASH)
        } else {
            verify_proof(state_root, key, None, &p.proof).map_err(|e| {
                bad(format!("account {}: exclusion proof invalid: {e}", p.address))
            })?;
            (false, KECCAK_EMPTY, EMPTY_ROOT_HASH)
        }
    } else {
        let acc = TrieAccount {
            nonce: p.nonce,
            balance: p.balance,
            storage_root: p.storage_root,
            code_hash: p.code_hash,
        };
        verify_proof(state_root, key, Some(alloy_rlp::encode(acc)), &p.proof)
            .map_err(|e| bad(format!("account {}: {e}", p.address)))?;
        (true, p.code_hash, p.storage_root)
    };

    let mut storage = HashMap::new();
    for s in &p.storage {
        let skey = Nibbles::unpack(keccak256(s.slot));
        let expected = if s.value.is_zero() { None } else { Some(alloy_rlp::encode(s.value)) };
        verify_proof(storage_root, skey, expected, &s.proof)
            .map_err(|e| bad(format!("slot {} of {}: {e}", s.slot, p.address)))?;
        if storage.insert(s.slot, s.value).is_some() {
            return Err(Refusal::new(RefusalCode::Malformed, format!("duplicate slot {}", s.slot)));
        }
    }
    Ok(ProvenAccount {
        exists,
        nonce: p.nonce,
        balance: p.balance,
        code_hash,
        storage_root,
        storage,
    })
}

pub fn verify_bundle(state_root: B256, bundle: &ProofBundle) -> Result<ProvenState, Refusal> {
    let mut st = ProvenState::default();
    for p in &bundle.accounts {
        let acc = verify_account(state_root, p)?;
        if st.accounts.insert(p.address, acc).is_some() {
            return Err(Refusal::new(RefusalCode::Malformed, format!("duplicate account {}", p.address)));
        }
    }
    for code in &bundle.codes {
        let h = keccak256(code);
        if !st.accounts.values().any(|a| a.exists && a.code_hash == h) {
            return Err(Refusal::new(
                RefusalCode::CodeHashMismatch,
                format!("code blob {h} matches no proven account's codeHash"),
            ));
        }
        st.codes.insert(h, code.clone());
    }
    Ok(st)
}
