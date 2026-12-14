//! What a hostile host (compromised RPC, malicious wallet software) does to a bundle.
//! Used only by the attack demos against our own devnet.

use alloy_primitives::{Address, B256, Bytes, U256};
use witness_core::bundle::ProofBundle;

#[derive(Clone, Debug)]
pub enum Tamper {
    /// Claim a different balance for an account (proof left as is).
    ForgeBalance { account: Address, add: U256 },
    /// Swap in different bytecode for an account's code blob.
    ForgeCode { account: Address, code: Bytes },
    /// Drop one storage proof the transaction reads.
    DropSlot { account: Address, slot: B256 },
}

impl Tamper {
    pub fn describe(&self) -> String {
        match self {
            Tamper::ForgeBalance { account, add } => format!("claims {account} has {add} more wei"),
            Tamper::ForgeCode { account, code } => format!("swaps {account}'s code for {} other bytes", code.len()),
            Tamper::DropSlot { account, slot } => format!("drops slot {slot} of {account}"),
        }
    }
}

pub fn apply(b: &mut ProofBundle, t: &Tamper) -> bool {
    match t {
        Tamper::ForgeBalance { account, add } => {
            if let Some(a) = b.accounts.iter_mut().find(|a| a.address == *account) {
                a.balance += *add;
                return true;
            }
            false
        }
        Tamper::ForgeCode { account, code } => {
            let Some(a) = b.accounts.iter().find(|a| a.address == *account) else { return false };
            let h = a.code_hash;
            let before = b.codes.len();
            b.codes.retain(|c| alloy_primitives::keccak256(c) != h);
            b.codes.push(code.clone());
            b.codes.len() == before
        }
        Tamper::DropSlot { account, slot } => {
            if let Some(a) = b.accounts.iter_mut().find(|a| a.address == *account) {
                let n = a.storage.len();
                a.storage.retain(|s| s.slot != *slot);
                return a.storage.len() < n;
            }
            false
        }
    }
}
