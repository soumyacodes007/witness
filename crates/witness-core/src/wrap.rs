//! Build the transactions the device actually signs. Pure functions of (intent, bounds,
//! gas): the verify side simulates exactly what the signer side signs.

#[allow(unused_imports)]
use crate::prelude::*;

use crate::abi::{self, Bounds, Call, SafeTx};
use crate::bundle::Fees;
use alloy_consensus::{TxEip1559, TxEip7702};
use alloy_eips::eip7702::Authorization;
use alloy_primitives::{Address, B256, Bytes, TxKind, U256};
use alloy_sol_types::{SolCall, SolStruct, eip712_domain};

/// `account.execute(calls, bounds)` calldata.
pub fn execute_calldata(calls: Vec<Call>, b: &Bounds) -> Bytes {
    abi::executeCall { calls, b: b.clone() }.abi_encode().into()
}

/// MultiSendCallOnly packed encoding: op(1) ‖ to(20) ‖ value(32) ‖ len(32) ‖ data.
pub fn multisend_packed(txs: &[(Address, U256, Bytes)]) -> Bytes {
    let mut out = Vec::new();
    for (to, value, data) in txs {
        out.push(0u8);
        out.extend_from_slice(to.as_slice());
        out.extend_from_slice(&value.to_be_bytes::<32>());
        out.extend_from_slice(&U256::from(data.len()).to_be_bytes::<32>());
        out.extend_from_slice(data);
    }
    out.into()
}

pub fn safe_tx(to: Address, value: U256, data: Bytes, operation: u8, nonce: U256) -> SafeTx {
    SafeTx {
        to,
        value,
        data,
        operation,
        safeTxGas: U256::ZERO,
        baseGas: U256::ZERO,
        gasPrice: U256::ZERO,
        gasToken: Address::ZERO,
        refundReceiver: Address::ZERO,
        nonce,
    }
}

/// EIP-712 `safeTxHash` (Safe ≥ 1.3 domain: chainId + verifyingContract).
pub fn safe_tx_hash(chain_id: u64, safe: Address, tx: &SafeTx) -> B256 {
    let domain = eip712_domain! { chain_id: chain_id, verifying_contract: safe, };
    tx.eip712_signing_hash(&domain)
}

/// The Safe transaction the device signs: DELEGATECALL into MultiSendCallOnly running
/// `[assert.snapshot(b), original call, assert.check(b)]` from the Safe's context.
pub fn safe_wrapped(multisend: Address, assert: Address, orig: &SafeTx, b: &Bounds) -> SafeTx {
    let snap: Bytes = abi::snapshotCall { b: b.clone() }.abi_encode().into();
    let chk: Bytes = abi::checkCall { b: b.clone() }.abi_encode().into();
    let packed = multisend_packed(&[
        (assert, U256::ZERO, snap),
        (orig.to, orig.value, orig.data.clone()),
        (assert, U256::ZERO, chk),
    ]);
    let data: Bytes = abi::multiSendCall { transactions: packed }.abi_encode().into();
    safe_tx(multisend, U256::ZERO, data, 1, orig.nonce)
}

/// Approved-hash style signatures (v = 1, r = owner) for simulation, sorted by owner.
pub fn approved_hash_signatures(owners: &[Address]) -> Bytes {
    let mut o = owners.to_vec();
    o.sort();
    let mut out = Vec::new();
    for a in o {
        out.extend_from_slice(B256::left_padding_from(a.as_slice()).as_slice());
        out.extend_from_slice(&[0u8; 32]);
        out.push(1);
    }
    out.into()
}

pub fn exec_transaction_calldata(tx: &SafeTx, signatures: Bytes) -> Bytes {
    abi::execTransactionCall {
        to: tx.to,
        value: tx.value,
        data: tx.data.clone(),
        operation: tx.operation,
        safeTxGas: tx.safeTxGas,
        baseGas: tx.baseGas,
        gasPrice: tx.gasPrice,
        gasToken: tx.gasToken,
        refundReceiver: tx.refundReceiver,
        signatures,
    }
    .abi_encode()
    .into()
}

pub fn gas_with_margin(sim_gas: u64) -> u64 {
    sim_gas * 13 / 10 + 30_000
}

pub fn account_tx(chain_id: u64, nonce: u64, account: Address, data: Bytes, gas: u64, fees: &Fees) -> TxEip1559 {
    TxEip1559 {
        chain_id,
        nonce,
        gas_limit: gas,
        max_fee_per_gas: fees.max_fee_per_gas,
        max_priority_fee_per_gas: fees.max_priority_fee_per_gas,
        to: TxKind::Call(account),
        value: U256::ZERO,
        access_list: Default::default(),
        input: data,
    }
}

/// Self-sponsored delegation: the sender is the authority, so the authorization nonce is
/// the transaction nonce + 1.
pub fn delegation(auth_chain_id: u64, delegate: Address, tx_nonce: u64) -> Authorization {
    Authorization { chain_id: U256::from(auth_chain_id), address: delegate, nonce: tx_nonce + 1 }
}

pub fn delegation_tx_unsigned(chain_id: u64, nonce: u64, account: Address, fees: &Fees) -> TxEip7702 {
    TxEip7702 {
        chain_id,
        nonce,
        gas_limit: 120_000,
        max_fee_per_gas: fees.max_fee_per_gas,
        max_priority_fee_per_gas: fees.max_priority_fee_per_gas,
        to: account,
        value: U256::ZERO,
        access_list: Default::default(),
        authorization_list: Vec::new(),
        input: Bytes::new(),
    }
}
