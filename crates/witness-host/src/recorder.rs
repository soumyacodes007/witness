//! RPC-backed state source that records `eth_getProof` output for everything read.
//! The host runs the device's own analysis on it, then ships the recorded proofs.

use crate::rpc::{Rpc, hex_b256, hex_bytes, hex_u64, hex_u256, q};
use alloy_primitives::{Address, B256, Bytes, U256};
use alloy_trie::{EMPTY_ROOT_HASH, KECCAK_EMPTY};
use revm::Database;
use revm::bytecode::Bytecode;
use revm::primitives::StorageKey;
use revm::state::AccountInfo;
use serde_json::json;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;
use witness_core::bundle::{AccountProof, BUNDLE_VERSION, ProofBundle, SignedHead, StorageProof};
use witness_core::db::{AccountView, DbError, MissingState, Overrides, StateSource};

#[derive(Default)]
struct Cache {
    accounts: BTreeMap<Address, AccountProof>,
    codes: BTreeMap<B256, Bytes>,
}

#[derive(Clone)]
pub struct Recorder<'r> {
    rpc: &'r Rpc,
    pub block: u64,
    pub head_hash: B256,
    cache: Rc<RefCell<Cache>>,
}

fn backend(e: anyhow::Error) -> DbError {
    DbError::Backend(format!("{e:#}"))
}

fn empty(p: &AccountProof) -> bool {
    p.nonce == 0
        && p.balance.is_zero()
        && (p.code_hash == KECCAK_EMPTY || p.code_hash == B256::ZERO)
        && (p.storage_root == EMPTY_ROOT_HASH || p.storage_root == B256::ZERO)
}

impl<'r> Recorder<'r> {
    pub fn new(rpc: &'r Rpc, block: u64, head_hash: B256) -> Self {
        Recorder { rpc, block, head_hash, cache: Rc::new(RefCell::new(Cache::default())) }
    }

    fn get_proof(&self, a: Address, slots: &[B256]) -> anyhow::Result<AccountProof> {
        let v = self.rpc.call("eth_getProof", json!([a, slots, q(self.block)]))?;
        let mut storage = Vec::new();
        for (i, s) in v["storageProof"].as_array().cloned().unwrap_or_default().iter().enumerate() {
            storage.push(StorageProof {
                slot: slots[i],
                value: hex_u256(&s["value"])?,
                proof: s["proof"].as_array().cloned().unwrap_or_default().iter().map(hex_bytes).collect::<Result<_, _>>()?,
            });
        }
        Ok(AccountProof {
            address: a,
            nonce: hex_u64(&v["nonce"])?,
            balance: hex_u256(&v["balance"])?,
            storage_root: hex_b256(&v["storageHash"])?,
            code_hash: hex_b256(&v["codeHash"])?,
            proof: v["accountProof"].as_array().cloned().unwrap_or_default().iter().map(hex_bytes).collect::<Result<_, _>>()?,
            storage,
        })
    }

    fn ensure_account(&self, a: Address) -> Result<AccountProof, DbError> {
        if let Some(p) = self.cache.borrow().accounts.get(&a) {
            return Ok(p.clone());
        }
        let mut p = self.get_proof(a, &[]).map_err(backend)?;
        p.storage.clear();
        if !empty(&p) && p.code_hash != KECCAK_EMPTY && p.code_hash != B256::ZERO {
            let code = hex_bytes(&self.rpc.call("eth_getCode", json!([a, q(self.block)])).map_err(backend)?).map_err(backend)?;
            self.cache.borrow_mut().codes.insert(p.code_hash, code);
        }
        self.cache.borrow_mut().accounts.insert(a, p.clone());
        Ok(p)
    }

    fn ensure_slot(&self, a: Address, slot: B256) -> Result<U256, DbError> {
        let acc = self.ensure_account(a)?;
        if empty(&acc) {
            return Ok(U256::ZERO);
        }
        if let Some(s) = acc.storage.iter().find(|s| s.slot == slot) {
            return Ok(s.value);
        }
        let p = self.get_proof(a, &[slot]).map_err(backend)?;
        let sp = p.storage.into_iter().next().ok_or_else(|| DbError::Backend("no storage proof".into()))?;
        let v = sp.value;
        self.cache.borrow_mut().accounts.get_mut(&a).unwrap().storage.push(sp);
        Ok(v)
    }

    /// Everything recorded so far, as a bundle for `head`.
    pub fn bundle(&self, head: SignedHead) -> ProofBundle {
        let c = self.cache.borrow();
        let mut accounts: Vec<AccountProof> = c.accounts.values().cloned().collect();
        for a in &mut accounts {
            a.storage.sort_by_key(|s| s.slot);
        }
        ProofBundle { version: BUNDLE_VERSION, head, accounts, codes: c.codes.values().cloned().collect() }
    }
}

impl<'r> StateSource for Recorder<'r> {
    type Db = RecDb<'r>;

    fn db(&self, ov: &Overrides) -> RecDb<'r> {
        RecDb { rec: self.clone(), ov: ov.clone() }
    }

    fn account(&self, a: Address) -> Result<AccountView, DbError> {
        let p = self.ensure_account(a)?;
        Ok(AccountView { exists: !empty(&p), nonce: p.nonce, balance: p.balance, code_hash: p.code_hash })
    }

    fn storage(&self, a: Address, slot: B256) -> Result<U256, DbError> {
        self.ensure_slot(a, slot)
    }

    fn code(&self, a: Address) -> Result<Bytes, DbError> {
        let p = self.ensure_account(a)?;
        if empty(&p) || p.code_hash == KECCAK_EMPTY {
            return Ok(Bytes::new());
        }
        self.cache
            .borrow()
            .codes
            .get(&p.code_hash)
            .cloned()
            .ok_or(DbError::Missing(MissingState::Code(p.code_hash)))
    }
}

pub struct RecDb<'r> {
    rec: Recorder<'r>,
    ov: Overrides,
}

impl Database for RecDb<'_> {
    type Error = DbError;

    fn basic(&mut self, address: Address) -> Result<Option<AccountInfo>, DbError> {
        let p = self.rec.ensure_account(address)?;
        if empty(&p) {
            return Ok(None);
        }
        let code = self.rec.cache.borrow().codes.get(&p.code_hash).map(|c| witness_core::db::bytecode(c.clone()));
        Ok(Some(AccountInfo { balance: p.balance, nonce: p.nonce, code_hash: p.code_hash, code, ..Default::default() }))
    }

    fn code_by_hash(&mut self, code_hash: B256) -> Result<Bytecode, DbError> {
        if code_hash == KECCAK_EMPTY || code_hash == B256::ZERO {
            return Ok(Bytecode::default());
        }
        self.rec
            .cache
            .borrow()
            .codes
            .get(&code_hash)
            .map(|c| witness_core::db::bytecode(c.clone()))
            .ok_or(DbError::Missing(MissingState::Code(code_hash)))
    }

    fn storage(&mut self, address: Address, index: StorageKey) -> Result<U256, DbError> {
        let slot = B256::from(index);
        if let Some(v) = self.ov.storage.get(&(address, slot)) {
            return Ok(*v);
        }
        self.rec.ensure_slot(address, slot)
    }

    fn block_hash(&mut self, number: u64) -> Result<B256, DbError> {
        if number == self.rec.block {
            Ok(self.rec.head_hash)
        } else {
            Err(DbError::Missing(MissingState::BlockHash(number)))
        }
    }
}
