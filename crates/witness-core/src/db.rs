//! State access for the simulator.
//!
//! [`StateSource`] is implemented twice: by [`ProvenSource`] on the device (proven state
//! only, fail-closed) and by the host's RPC recorder (fetches and records proofs). The
//! analysis code is shared, so both sides read exactly the same accounts and slots.

#[allow(unused_imports)]
use crate::prelude::*;

use crate::proofs::ProvenState;
use alloy_primitives::{Address, B256, Bytes, U256, keccak256};
use alloy_trie::KECCAK_EMPTY;
use revm::Database;
use revm::bytecode::Bytecode;
use revm::database_interface::DBErrorMarker;
use revm::primitives::StorageKey;
use revm::state::AccountInfo;
use alloc::collections::BTreeMap as HashMap;
use core::fmt;

/// State the device could not prove.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MissingState {
    Account(Address),
    Slot(Address, B256),
    Code(B256),
    BlockHash(u64),
}

impl fmt::Display for MissingState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MissingState::Account(a) => write!(f, "account {a} not proven"),
            MissingState::Slot(a, s) => write!(f, "slot {s} of {a} not proven"),
            MissingState::Code(h) => write!(f, "code {h} not provided"),
            MissingState::BlockHash(n) => write!(f, "BLOCKHASH({n}) not supported"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DbError {
    Missing(MissingState),
    Backend(String),
}

impl fmt::Display for DbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DbError::Missing(m) => write!(f, "{m}"),
            DbError::Backend(e) => write!(f, "backend: {e}"),
        }
    }
}
impl core::error::Error for DbError {}
impl DBErrorMarker for DbError {}

/// Storage values assumed rather than proven. Only used to model the other Safe owners'
/// signatures (`approvedHashes[owner][hash] = 1`); every override is shown on screen.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Overrides {
    pub storage: HashMap<(Address, B256), U256>,
}

/// Pre-state view used by the analysis outside the EVM.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountView {
    pub exists: bool,
    pub nonce: u64,
    pub balance: U256,
    pub code_hash: B256,
}

pub trait StateSource {
    type Db: Database<Error = DbError>;
    /// A fresh EVM database (no committed changes) with the given overrides.
    fn db(&self, ov: &Overrides) -> Self::Db;
    fn account(&self, a: Address) -> Result<AccountView, DbError>;
    fn storage(&self, a: Address, slot: B256) -> Result<U256, DbError>;
    /// Runtime code of `a` (empty for accounts without code).
    fn code(&self, a: Address) -> Result<Bytes, DbError>;
}

/// Device side: reads only what the bundle proved.
pub struct ProvenSource<'a> {
    pub state: &'a ProvenState,
    pub head_number: u64,
    pub head_hash: B256,
}

impl<'a> ProvenSource<'a> {
    fn view(&self, a: Address) -> Result<AccountView, DbError> {
        let acc = self.state.account(&a).ok_or(DbError::Missing(MissingState::Account(a)))?;
        Ok(AccountView { exists: acc.exists, nonce: acc.nonce, balance: acc.balance, code_hash: acc.code_hash })
    }
}

impl<'a> StateSource for ProvenSource<'a> {
    type Db = ProvenDb<'a>;
    fn db(&self, ov: &Overrides) -> ProvenDb<'a> {
        ProvenDb { state: self.state, ov: ov.clone(), head_number: self.head_number, head_hash: self.head_hash }
    }
    fn account(&self, a: Address) -> Result<AccountView, DbError> {
        self.view(a)
    }
    fn storage(&self, a: Address, slot: B256) -> Result<U256, DbError> {
        self.state.slot(&a, &slot).ok_or(DbError::Missing(MissingState::Slot(a, slot)))
    }
    fn code(&self, a: Address) -> Result<Bytes, DbError> {
        let v = self.view(a)?;
        if !v.exists || v.code_hash == KECCAK_EMPTY {
            return Ok(Bytes::new());
        }
        self.state
            .codes
            .get(&v.code_hash)
            .cloned()
            .ok_or(DbError::Missing(MissingState::Code(v.code_hash)))
    }
}

/// revm database over proven state. Any read the bundle did not prove is an error, which
/// aborts the simulation: a host that hides state gets a refusal, never a wrong answer.
pub struct ProvenDb<'a> {
    state: &'a ProvenState,
    ov: Overrides,
    head_number: u64,
    head_hash: B256,
}

impl Database for ProvenDb<'_> {
    type Error = DbError;

    fn basic(&mut self, address: Address) -> Result<Option<AccountInfo>, DbError> {
        let acc = self.state.account(&address).ok_or(DbError::Missing(MissingState::Account(address)))?;
        if !acc.exists {
            return Ok(None);
        }
        let code = self.state.codes.get(&acc.code_hash).map(|c| bytecode(c.clone()));
        Ok(Some(AccountInfo {
            balance: acc.balance,
            nonce: acc.nonce,
            code_hash: acc.code_hash,
            code,
            ..Default::default()
        }))
    }

    fn code_by_hash(&mut self, code_hash: B256) -> Result<Bytecode, DbError> {
        if code_hash == KECCAK_EMPTY || code_hash == B256::ZERO {
            return Ok(Bytecode::default());
        }
        self.state
            .codes
            .get(&code_hash)
            .map(|c| bytecode(c.clone()))
            .ok_or(DbError::Missing(MissingState::Code(code_hash)))
    }

    fn storage(&mut self, address: Address, index: StorageKey) -> Result<U256, DbError> {
        let slot = B256::from(index);
        if let Some(v) = self.ov.storage.get(&(address, slot)) {
            return Ok(*v);
        }
        self.state.slot(&address, &slot).ok_or(DbError::Missing(MissingState::Slot(address, slot)))
    }

    fn block_hash(&mut self, number: u64) -> Result<B256, DbError> {
        if number == self.head_number {
            Ok(self.head_hash)
        } else {
            Err(DbError::Missing(MissingState::BlockHash(number)))
        }
    }
}

/// Storage slot of `mapping(address => ...)` at `base` for key `k`.
/// Code blob -> revm bytecode, without panicking on anything a chain (or a host) can
/// produce. revm 43 panics on `0xef0101 || addr` (EIP-7851, an "unsupported" 7702
/// version); it executes exactly like `0xef0100 || addr`, so it maps to the same
/// delegation. Other undecodable 0xef code runs as legacy bytes (invalid at byte 0).
pub fn bytecode(c: Bytes) -> Bytecode {
    if c.len() == 23 && c[0] == 0xef && c[1] == 0x01 && c[2] == 0x01 {
        return Bytecode::new_eip7702(Address::from_slice(&c[3..]));
    }
    Bytecode::new_raw_checked(c.clone()).unwrap_or_else(|_| Bytecode::new_legacy(c))
}

pub fn mapping_slot_addr(k: Address, base: B256) -> B256 {
    let mut buf = [0u8; 64];
    buf[12..32].copy_from_slice(k.as_slice());
    buf[32..].copy_from_slice(base.as_slice());
    keccak256(buf)
}

/// Storage slot of `mapping(bytes32 => ...)` at `base` for key `k`.
pub fn mapping_slot_b256(k: B256, base: B256) -> B256 {
    let mut buf = [0u8; 64];
    buf[..32].copy_from_slice(k.as_slice());
    buf[32..].copy_from_slice(base.as_slice());
    keccak256(buf)
}

pub fn slot_u64(n: u64) -> B256 {
    B256::from(U256::from(n))
}
