//! Differential check: what the device simulated (revm on proven state) against what
//! the devnet actually did when the transaction was included.
//!
//! The actual side comes from the node's own `prestateTracer` in diff mode (every
//! balance and storage slot the included transaction changed) plus the receipt's
//! Transfer logs. The simulated side is the device's [`Effects`]. Simulation runs with
//! gas price 0, so the transaction sender's balance is compared after adding back the
//! fee it really paid, and the block's coinbase (which receives that fee) is skipped.

use std::collections::{BTreeMap, BTreeSet};

use alloy_primitives::{Address, B256, I256, U256};
use alloy_sol_types::SolEvent;
use anyhow::{Result, anyhow};
use serde_json::{Value, json};
use witness_core::abi::Transfer;
use witness_core::effects::Effects;

use crate::rpc::Rpc;

fn u256(v: &Value) -> Result<U256> {
    v.as_str().ok_or_else(|| anyhow!("not a hex string: {v}"))?.parse().map_err(|e| anyhow!("{e}"))
}

#[derive(Debug, Default)]
pub struct Actual {
    pub balances: BTreeMap<Address, (U256, U256)>,
    pub storage: BTreeMap<(Address, B256), (U256, U256)>,
    pub transfers: Vec<(Address, Address, Address, U256)>,
    pub sender: Address,
    pub fee: U256,
    pub coinbase: Address,
}

pub fn actual(rpc: &Rpc, tx: B256) -> Result<Actual> {
    let t = rpc.call(
        "debug_traceTransaction",
        json!([tx, {"tracer": "prestateTracer", "tracerConfig": {"diffMode": true}}]),
    )?;
    let (pre, post) = (&t["pre"], &t["post"]);
    let mut a = Actual::default();
    let empty = serde_json::Map::new();
    let accounts: BTreeSet<String> = pre
        .as_object()
        .unwrap_or(&empty)
        .keys()
        .chain(post.as_object().unwrap_or(&empty).keys())
        .cloned()
        .collect();
    for k in accounts {
        let addr: Address = k.parse()?;
        let (p, q) = (&pre[&k], &post[&k]);
        // diff mode: post lists only fields that changed
        if !q["balance"].is_null() {
            let before = if p["balance"].is_null() { U256::ZERO } else { u256(&p["balance"])? };
            a.balances.insert(addr, (before, u256(&q["balance"])?));
        }
        let mut slots: BTreeSet<String> = BTreeSet::new();
        for side in [p, q] {
            if let Some(m) = side["storage"].as_object() {
                slots.extend(m.keys().cloned());
            }
        }
        for s in slots {
            let before = if p["storage"][&s].is_null() { U256::ZERO } else { u256(&p["storage"][&s])? };
            // in pre but not in post = cleared to zero
            let after = if q["storage"][&s].is_null() { U256::ZERO } else { u256(&q["storage"][&s])? };
            if before != after {
                a.storage.insert((addr, s.parse()?), (before, after));
            }
        }
    }
    let r = rpc.call("eth_getTransactionReceipt", json!([tx]))?;
    a.sender = r["from"].as_str().ok_or_else(|| anyhow!("receipt from"))?.parse()?;
    a.fee = u256(&r["gasUsed"])? * u256(&r["effectiveGasPrice"])?;
    let blk = rpc.call("eth_getBlockByHash", json!([r["blockHash"], false]))?;
    a.coinbase = blk["miner"].as_str().ok_or_else(|| anyhow!("miner"))?.parse()?;
    for l in r["logs"].as_array().unwrap_or(&vec![]) {
        let topics: Vec<B256> = l["topics"].as_array().unwrap_or(&vec![]).iter().filter_map(|t| t.as_str()?.parse().ok()).collect();
        if topics.len() == 3 && topics[0] == Transfer::SIGNATURE_HASH {
            let data: alloy_primitives::Bytes = l["data"].as_str().unwrap_or("0x").parse()?;
            a.transfers.push((
                l["address"].as_str().unwrap_or_default().parse()?,
                Address::from_word(topics[1]),
                Address::from_word(topics[2]),
                U256::from_be_slice(&data),
            ));
        }
    }
    Ok(a)
}

/// Every difference between the simulation and the chain. Empty = they agree.
pub fn compare(fx: &Effects, a: &Actual) -> Vec<String> {
    let mut out = vec![];
    // storage: same set of changed slots, same before and after values
    let sim: BTreeMap<(Address, B256), (U256, U256)> =
        fx.storage_writes.iter().map(|w| ((w.account, w.slot), (w.before, w.after))).collect();
    for (k, v) in &a.storage {
        match sim.get(k) {
            Some(s) if s == v => {}
            Some(s) => out.push(format!("slot {}:{} chain {:?} sim {:?}", k.0, k.1, v, s)),
            None => out.push(format!("slot {}:{} changed on chain {:?} but not in the simulation", k.0, k.1, v)),
        }
    }
    for k in sim.keys() {
        if !a.storage.contains_key(k) {
            out.push(format!("slot {}:{} changed in the simulation but not on chain", k.0, k.1));
        }
    }
    // balances: chain delta (+ fee for the sender) = simulated delta
    let accts: BTreeSet<Address> = a.balances.keys().copied().chain(fx.eth.iter().map(|e| e.account)).collect();
    for acct in accts {
        if acct == a.coinbase {
            continue;
        }
        let mut chain = a
            .balances
            .get(&acct)
            .map(|(b, p)| I256::from_raw(*p).wrapping_sub(I256::from_raw(*b)))
            .unwrap_or(I256::ZERO);
        if acct == a.sender {
            chain = chain.wrapping_add(I256::from_raw(a.fee));
        }
        let sim = fx.eth_delta(acct);
        if chain != sim {
            out.push(format!("balance {acct}: chain delta {chain} (fee added back) sim delta {sim}"));
        }
    }
    // token transfers: same multiset
    let mut c: Vec<_> = a.transfers.clone();
    let mut s: Vec<_> = fx.transfers.iter().map(|t| (t.token, t.from, t.to, t.amount)).collect();
    c.sort();
    s.sort();
    if c != s {
        out.push(format!("Transfer logs: chain {c:?} sim {s:?}"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use witness_core::effects::{EthChange, StorageWrite, TokenTransfer};

    fn agree() -> (Effects, Actual) {
        let (dev, friend, token, cb) = (Address::repeat_byte(1), Address::repeat_byte(2), Address::repeat_byte(3), Address::repeat_byte(9));
        let slot = B256::repeat_byte(7);
        let one = U256::from(1000u64);
        let fx = Effects {
            eth: vec![
                EthChange { account: dev, delta: -I256::from_raw(one) },
                EthChange { account: friend, delta: I256::from_raw(one) },
            ],
            storage_writes: vec![StorageWrite { account: token, slot, before: U256::from(5), after: U256::from(6) }],
            transfers: vec![TokenTransfer { token, from: dev, to: friend, amount: U256::from(42) }],
            ..Default::default()
        };
        let fee = U256::from(21u64);
        let mut a = Actual { sender: dev, fee, coinbase: cb, ..Default::default() };
        a.balances.insert(dev, (U256::from(5000), U256::from(5000) - one - fee));
        a.balances.insert(friend, (U256::ZERO, one));
        a.balances.insert(cb, (U256::ZERO, fee));
        a.storage.insert((token, slot), (U256::from(5), U256::from(6)));
        a.transfers.push((token, dev, friend, U256::from(42)));
        (fx, a)
    }

    #[test]
    fn agreeing_states_compare_clean() {
        let (fx, a) = agree();
        assert_eq!(compare(&fx, &a), Vec::<String>::new());
    }

    #[test]
    fn every_kind_of_disagreement_is_reported() {
        let (fx, mut a) = agree();
        a.storage.insert((Address::repeat_byte(3), B256::repeat_byte(7)), (U256::from(5), U256::from(7)));
        assert_eq!(compare(&fx, &a).len(), 1, "wrong slot value");

        let (fx, mut a) = agree();
        a.storage.insert((Address::repeat_byte(4), B256::ZERO), (U256::ZERO, U256::from(1)));
        assert_eq!(compare(&fx, &a).len(), 1, "extra slot on chain");

        let (fx, mut a) = agree();
        a.storage.clear();
        assert_eq!(compare(&fx, &a).len(), 1, "slot only in the simulation");

        let (fx, mut a) = agree();
        a.balances.get_mut(&Address::repeat_byte(2)).unwrap().1 += U256::from(1);
        assert_eq!(compare(&fx, &a).len(), 1, "one wei off");

        let (fx, mut a) = agree();
        a.balances.insert(Address::repeat_byte(5), (U256::from(1), U256::ZERO));
        assert_eq!(compare(&fx, &a).len(), 1, "an account the simulation did not touch lost ETH");

        let (fx, mut a) = agree();
        a.transfers[0].3 = U256::from(43);
        assert_eq!(compare(&fx, &a).len(), 1, "Transfer amount");
    }
}
