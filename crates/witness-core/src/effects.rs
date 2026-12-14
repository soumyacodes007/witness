//! Turn a simulation into structured effects: what moved, what was approved, which code
//! ran in whose context, which storage and code changed.

#[allow(unused_imports)]
use crate::prelude::*;

use crate::abi::{self, EIP1967_IMPL_SLOT};
use crate::db::{DbError, StateSource};
use crate::exec::SimOutput;
use alloy_primitives::{Address, B256, Bytes, I256, U256};
use alloy_sol_types::{SolError, SolEvent};
use revm::interpreter::CallScheme;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EthChange {
    pub account: Address,
    pub delta: I256,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenTransfer {
    pub token: Address,
    pub from: Address,
    pub to: Address,
    pub amount: U256,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenApproval {
    pub token: Address,
    pub owner: Address,
    pub spender: Address,
    pub amount: U256,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperatorApproval {
    pub token: Address,
    pub owner: Address,
    pub operator: Address,
    pub approved: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DelegateCall {
    /// Whose storage and balance the foreign code runs with.
    pub context: Address,
    pub code: Address,
    pub code_hash: B256,
    pub reverted: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageWrite {
    pub account: Address,
    pub slot: B256,
    pub before: U256,
    pub after: U256,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeChange {
    pub account: Address,
    pub before: B256,
    pub after: B256,
}

/// EIP-7851 (draft): `account`'s code becomes `0xef0101 || delegate` at the end of the
/// transaction. Its ECDSA key is disabled for good.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DelegationChange {
    pub account: Address,
    /// Indicator before (0xef0100/0xef0101 || old delegate).
    pub before: Bytes,
    pub delegate: Address,
    pub delegate_code_hash: B256,
    /// The account's `keccak256("witness.pq.key")` slot after the transaction.
    pub pq_key: B256,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Upgradeable {
    pub proxy: Address,
    pub implementation: Address,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Effects {
    pub success: bool,
    pub revert: Option<String>,
    pub gas_used: u64,
    pub eth: Vec<EthChange>,
    pub transfers: Vec<TokenTransfer>,
    pub approvals: Vec<TokenApproval>,
    pub operator_approvals: Vec<OperatorApproval>,
    pub delegatecalls: Vec<DelegateCall>,
    pub storage_writes: Vec<StorageWrite>,
    pub code_changes: Vec<CodeChange>,
    pub upgradeable: Vec<Upgradeable>,
    pub selfdestructs: Vec<Address>,
    #[serde(default)]
    pub delegation_changes: Vec<DelegationChange>,
}

impl Effects {
    pub fn eth_delta(&self, a: Address) -> I256 {
        self.eth.iter().filter(|e| e.account == a).map(|e| e.delta).fold(I256::ZERO, |x, y| x + y)
    }

    /// Net token flow for `a` per token, from Transfer logs.
    pub fn token_deltas(&self, a: Address) -> Vec<(Address, I256)> {
        let mut out: Vec<(Address, I256)> = Vec::new();
        for t in &self.transfers {
            let d = if t.to == a && t.from != a {
                I256::from_raw(t.amount)
            } else if t.from == a && t.to != a {
                -I256::from_raw(t.amount)
            } else {
                continue;
            };
            match out.iter_mut().find(|(tok, _)| *tok == t.token) {
                Some((_, v)) => *v += d,
                None => out.push((t.token, d)),
            }
        }
        out
    }
}

pub fn decode_revert(data: &Bytes) -> String {
    if let Ok(e) = alloy_sol_types::Revert::abi_decode(data) {
        return format!("revert: {}", e.reason);
    }
    if let Ok(e) = abi::WitnessFloor::abi_decode(data) {
        return format!(
            "WitnessFloor(#{} token {} delta {} < min {})",
            e.index, e.token, e.delta, e.minDelta
        );
    }
    if let Ok(e) = abi::WitnessCap::abi_decode(data) {
        return format!("WitnessCap(token {} spender {} allowance {} > {})", e.token, e.spender, e.allowance, e.max);
    }
    if let Ok(e) = abi::WitnessCodeChanged::abi_decode(data) {
        return format!("WitnessCodeChanged({})", e.account);
    }
    if let Ok(e) = abi::WitnessSafeConfigChanged::abi_decode(data) {
        return format!("WitnessSafeConfigChanged({})", e.safe);
    }
    if let Ok(s) = core::str::from_utf8(data)
        && s.starts_with("halt")
    {
        return s.to_string();
    }
    format!("revert data 0x{}", alloy_primitives::hex::encode(data))
}

pub fn extract<S: StateSource>(sim: &SimOutput, src: &S) -> Result<Effects, DbError> {
    let mut fx = Effects {
        success: sim.success,
        revert: (!sim.success).then(|| decode_revert(&sim.output)),
        gas_used: sim.gas_used,
        ..Default::default()
    };

    // logs only exist for successful executions (revm drops them on revert)
    for log in &sim.logs {
        let topics = log.data.topics();
        if topics.is_empty() {
            continue;
        }
        if topics[0] == abi::Transfer::SIGNATURE_HASH && topics.len() == 3 && log.data.data.len() == 32 {
            if let Ok(ev) = abi::Transfer::decode_log_data(&log.data) {
                fx.transfers.push(TokenTransfer { token: log.address, from: ev.from, to: ev.to, amount: ev.value });
            }
        } else if topics[0] == abi::Approval::SIGNATURE_HASH && topics.len() == 3 && log.data.data.len() == 32 {
            if let Ok(ev) = abi::Approval::decode_log_data(&log.data) {
                fx.approvals.push(TokenApproval {
                    token: log.address,
                    owner: ev.owner,
                    spender: ev.spender,
                    amount: ev.value,
                });
            }
        } else if topics[0] == abi::ApprovalForAll::SIGNATURE_HASH
            && let Ok(ev) = abi::ApprovalForAll::decode_log_data(&log.data)
        {
            fx.operator_approvals.push(OperatorApproval {
                token: log.address,
                owner: ev.owner,
                operator: ev.operator,
                approved: ev.approved,
            });
        }
    }

    for c in &sim.calls {
        if matches!(c.scheme, CallScheme::DelegateCall | CallScheme::CallCode) {
            let code_hash = sim.state.get(&c.code_address).map(|a| a.info.code_hash).unwrap_or_default();
            fx.delegatecalls.push(DelegateCall {
                context: c.target,
                code: c.code_address,
                code_hash,
                reverted: c.reverted,
            });
        }
    }
    fx.selfdestructs = sim.selfdestructs.iter().map(|(c, _, _)| *c).collect();

    for d in &sim.self_delegations {
        let slot = crate::policy::pq_key_slot();
        let pq = match sim.state.get(&d.authority).and_then(|a| a.storage.get(&U256::from_be_bytes(slot.0))) {
            Some(s) => s.present_value,
            None => src.storage(d.authority, slot)?,
        };
        let delegate_code_hash = match sim.state.get(&d.delegate) {
            Some(a) => a.info.code_hash,
            None => src.account(d.delegate)?.code_hash,
        };
        fx.delegation_changes.push(DelegationChange {
            account: d.authority,
            before: src.code(d.authority)?,
            delegate: d.delegate,
            delegate_code_hash,
            pq_key: B256::from(pq),
        });
    }

    // deterministic order: sort touched accounts by address
    let mut touched: Vec<_> = sim.state.iter().filter(|(_, a)| a.is_touched()).collect();
    touched.sort_by_key(|(addr, _)| **addr);
    for (addr, acct) in touched {
        // Proxies whose implementation was read during execution: they can change later.
        if let Some(slot) = acct.storage.get(&U256::from_be_bytes(EIP1967_IMPL_SLOT.0)) {
            let imp = slot.present_value;
            if !imp.is_zero() {
                fx.upgradeable.push(Upgradeable {
                    proxy: *addr,
                    implementation: Address::from_word(B256::from(imp)),
                });
            }
        }
        let pre = src.account(*addr)?;
        if sim.success {
            if acct.info.balance != pre.balance {
                let delta = I256::from_raw(acct.info.balance).wrapping_sub(I256::from_raw(pre.balance));
                fx.eth.push(EthChange { account: *addr, delta });
            }
            let pre_code = if pre.exists { pre.code_hash } else { alloy_trie::KECCAK_EMPTY };
            if acct.info.code_hash != pre_code
                && !(acct.info.code_hash == B256::ZERO && pre_code == alloy_trie::KECCAK_EMPTY)
            {
                fx.code_changes.push(CodeChange { account: *addr, before: pre_code, after: acct.info.code_hash });
            }
            let mut writes: Vec<_> = acct.storage.iter().filter(|(_, s)| s.is_changed()).collect();
            writes.sort_by_key(|(k, _)| **k);
            for (k, s) in writes {
                fx.storage_writes.push(StorageWrite {
                    account: *addr,
                    slot: B256::from(*k),
                    before: s.original_value,
                    after: s.present_value,
                });
            }
        }
    }
    Ok(fx)
}
