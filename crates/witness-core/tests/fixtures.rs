//! Tests on real bundles captured from the Anvil devnet by
//! `witness-demo --capture fixtures` (public chain data only, no keys).

use alloy_primitives::{Address, U256};
use serde::Deserialize;
use witness_core::RefusalCode;
use witness_core::bundle::{Intent, ProofBundle};
use witness_core::device::verify_and_analyze;
use witness_core::policy::DeviceConfig;

#[derive(Deserialize)]
struct Fixture {
    cfg: DeviceConfig,
    device: Address,
    tip: u64,
    intent: Intent,
    bundle: ProofBundle,
}

fn load(name: &str) -> Fixture {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures").join(format!("{name}.json"));
    serde_json::from_slice(&std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))).unwrap()
}

/// Ok(true) = the device would go on to sign (no refusal and a plan exists).
fn would_sign(f: &Fixture, bundle: &ProofBundle) -> Result<bool, RefusalCode> {
    match verify_and_analyze(&f.cfg, f.device, f.tip, bundle, &f.intent) {
        Ok(v) => Ok(v.analysis.refusal().is_none() && v.analysis.plan.is_some()),
        Err(r) => Err(r.code),
    }
}

const HONEST: [&str; 3] = ["honest-eth-send", "honest-safe-usdc", "vault-deposit"];

#[test]
fn honest_bundles_verify_and_produce_a_locked_plan() {
    for name in HONEST {
        let f = load(name);
        let v = verify_and_analyze(&f.cfg, f.device, f.tip, &f.bundle, &f.intent).unwrap_or_else(|r| panic!("{name}: {r}"));
        assert!(v.analysis.refusal().is_none(), "{name}: {:?}", v.analysis.findings);
        let b = v.analysis.bounds.as_ref().expect("bounds");
        assert!(b.lockCode, "{name}");
        assert!(v.analysis.plan.is_some(), "{name}");
    }
}

#[test]
fn honest_effects_match_what_the_intent_does() {
    let f = load("honest-eth-send");
    let v = verify_and_analyze(&f.cfg, f.device, f.tip, &f.bundle, &f.intent).unwrap();
    let one_eth = alloy_primitives::I256::try_from(10i128.pow(18)).unwrap();
    assert_eq!(v.analysis.effects.eth_delta(f.device), -one_eth);
    let b = v.analysis.bounds.unwrap();
    assert_eq!(b.floors[0].token, Address::ZERO);
    assert_eq!(b.floors[0].minDelta, -one_eth, "lock = exactly what was simulated (slippage 0)");

    let f = load("honest-safe-usdc");
    let v = verify_and_analyze(&f.cfg, f.device, f.tip, &f.bundle, &f.intent).unwrap();
    assert!(v.analysis.is_safe);
    assert!(v.analysis.bounds.unwrap().lockSafeConfig);
}

#[test]
fn bybit_bundle_is_refused_and_shows_the_implementation_swap() {
    let f = load("bybit-safe-delegatecall");
    let v = verify_and_analyze(&f.cfg, f.device, f.tip, &f.bundle, &f.intent).unwrap();
    let codes: Vec<_> = v
        .analysis
        .findings
        .iter()
        .filter_map(|x| match x.level {
            witness_core::policy::Level::Refuse(c) => Some(c),
            _ => None,
        })
        .collect();
    assert!(codes.contains(&RefusalCode::UnknownDelegatecall), "{codes:?}");
    assert!(codes.contains(&RefusalCode::SafeInvariantChanged), "{codes:?}");
    assert!(v.analysis.effects.storage_writes.iter().any(|w| w.slot.is_zero()), "slot 0 write visible");
    assert!(v.analysis.plan.is_none());
}

#[test]
fn flipping_any_byte_of_any_proof_node_is_refused() {
    for name in HONEST {
        let f = load(name);
        let mut tried = 0;
        for ai in 0..f.bundle.accounts.len() {
            for ni in 0..f.bundle.accounts[ai].proof.len() {
                let mut b = f.bundle.clone();
                let node = b.accounts[ai].proof[ni].to_vec();
                for pos in [0, node.len() / 2, node.len() - 1] {
                    let mut n = node.clone();
                    n[pos] ^= 0x01;
                    b.accounts[ai].proof[ni] = n.into();
                    assert_ne!(would_sign(&f, &b), Ok(true), "{name}: account {ai} node {ni} byte {pos}");
                    tried += 1;
                }
            }
            for si in 0..f.bundle.accounts[ai].storage.len() {
                for ni in 0..f.bundle.accounts[ai].storage[si].proof.len() {
                    let mut b = f.bundle.clone();
                    let mut n = b.accounts[ai].storage[si].proof[ni].to_vec();
                    let pos = n.len() / 2;
                    n[pos] ^= 0x80;
                    b.accounts[ai].storage[si].proof[ni] = n.into();
                    assert_ne!(would_sign(&f, &b), Ok(true), "{name}: account {ai} slot {si} node {ni}");
                    tried += 1;
                }
            }
        }
        assert!(tried > 20, "{name}: only {tried} mutations");
    }
}

#[test]
fn removing_any_account_slot_or_code_is_refused() {
    for name in HONEST {
        let f = load(name);
        for ai in 0..f.bundle.accounts.len() {
            let mut b = f.bundle.clone();
            b.accounts.remove(ai);
            assert_ne!(would_sign(&f, &b), Ok(true), "{name}: without account {ai}");
            for si in 0..f.bundle.accounts[ai].storage.len() {
                let mut b = f.bundle.clone();
                b.accounts[ai].storage.remove(si);
                assert_ne!(would_sign(&f, &b), Ok(true), "{name}: without slot {si} of account {ai}");
            }
        }
        for ci in 0..f.bundle.codes.len() {
            let mut b = f.bundle.clone();
            b.codes.remove(ci);
            assert_ne!(would_sign(&f, &b), Ok(true), "{name}: without code {ci}");
        }
    }
}

#[test]
fn forged_claims_are_refused() {
    let f = load("vault-deposit");
    for ai in 0..f.bundle.accounts.len() {
        let mut b = f.bundle.clone();
        b.accounts[ai].balance += U256::from(1);
        assert_eq!(would_sign(&f, &b), Err(RefusalCode::BadProof), "balance of account {ai}");
        let mut b = f.bundle.clone();
        b.accounts[ai].nonce += 1;
        assert_eq!(would_sign(&f, &b), Err(RefusalCode::BadProof), "nonce of account {ai}");
        for si in 0..f.bundle.accounts[ai].storage.len() {
            let mut b = f.bundle.clone();
            b.accounts[ai].storage[si].value += U256::from(1);
            assert_eq!(would_sign(&f, &b), Err(RefusalCode::BadProof), "slot {si} of account {ai}");
        }
    }
}

#[test]
fn header_must_come_from_the_pinned_oracle_and_not_be_stale() {
    let f = load("honest-eth-send");
    let mut cfg = f.cfg.clone();
    cfg.oracle = Address::repeat_byte(0x42);
    let r = verify_and_analyze(&cfg, f.device, f.tip, &f.bundle, &f.intent).err().unwrap();
    assert_eq!(r.code, RefusalCode::BadHeader);

    let mut b = f.bundle.clone();
    let mut h = b.head.header_rlp.to_vec();
    let last = h.len() - 1;
    h[last] ^= 1;
    b.head.header_rlp = h.into();
    assert!(matches!(would_sign(&f, &b), Err(RefusalCode::BadHeader)));

    let n = witness_core::header::decode_header(&f.bundle.head.header_rlp).unwrap().0.number;
    let r = verify_and_analyze(&f.cfg, f.device, n + 1, &f.bundle, &f.intent).err().unwrap();
    assert_eq!(r.code, RefusalCode::StaleHeader);
}
