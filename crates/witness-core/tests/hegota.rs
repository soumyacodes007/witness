//! S4 (EIP-7851, draft) policy tests on a real bundle captured from the Anvil devnet by
//! `scripts/demo-hegota.sh --capture fixtures`: the device's own account calls
//! `migrateToPQ`, which runs SETSELFDELEGATE (0xA7) in the device's EVM.

use alloy_primitives::{B256, keccak256};
use serde::Deserialize;
use witness_core::RefusalCode;
use witness_core::bundle::{Intent, ProofBundle};
use witness_core::device::verify_and_analyze;
use witness_core::policy::{DeviceConfig, Level};

#[derive(Deserialize)]
struct Fixture {
    cfg: DeviceConfig,
    device: alloy_primitives::Address,
    tip: u64,
    intent: Intent,
    bundle: ProofBundle,
    pq_pubkey_hex: String,
}

fn load() -> Fixture {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/hegota-migrate.json");
    serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap()
}

fn code(f: &Fixture, cfg: &DeviceConfig) -> Option<RefusalCode> {
    match verify_and_analyze(cfg, f.device, f.tip, &f.bundle, &f.intent) {
        Ok(v) => v.analysis.refusal().map(|r| r.code),
        Err(r) => Some(r.code),
    }
}

#[test]
fn honest_migration_is_a_permanent_warning_with_a_lock() {
    let f = load();
    let h = f.cfg.hegota.clone().unwrap();
    assert_eq!(h.pq_key, keccak256(alloy_primitives::hex::decode(&f.pq_pubkey_hex).unwrap()), "key id = keccak(leanSig pubkey)");
    let v = verify_and_analyze(&f.cfg, f.device, f.tip, &f.bundle, &f.intent).unwrap();
    let a = &v.analysis;
    assert!(a.refusal().is_none(), "{:?}", a.findings);
    assert_eq!(a.effects.delegation_changes.len(), 1);
    let d = &a.effects.delegation_changes[0];
    assert_eq!((d.account, d.delegate, d.pq_key), (f.device, h.pq_account, h.pq_key));
    assert!(a.findings.iter().any(|x| x.level == Level::Warn && x.text.contains("PERMANENT")));
    assert!(a.bounds.as_ref().unwrap().lockCode);
    assert!(a.plan.is_some());
}

#[test]
fn someone_elses_pq_key_is_a_permanent_lockout() {
    let f = load();
    let mut cfg = f.cfg.clone();
    cfg.hegota.as_mut().unwrap().pq_key = B256::repeat_byte(0x11);
    assert_eq!(code(&f, &cfg), Some(RefusalCode::PermanentLockout));
}

#[test]
fn unpinned_pq_account_code_is_a_permanent_lockout() {
    let f = load();
    let mut cfg = f.cfg.clone();
    cfg.hegota.as_mut().unwrap().pq_account_codehash = B256::repeat_byte(0x22);
    assert_eq!(code(&f, &cfg), Some(RefusalCode::PermanentLockout));
}

#[test]
fn unpinned_migrator_is_an_unknown_delegatecall() {
    let f = load();
    let mut cfg = f.cfg.clone();
    cfg.hegota.as_mut().unwrap().migrator_codehash = B256::repeat_byte(0x33);
    // with the migrator not allowed, the PQ-key write is no longer excused either
    let c = code(&f, &cfg);
    assert!(matches!(c, Some(RefusalCode::UnknownDelegatecall) | Some(RefusalCode::PermanentLockout)), "{c:?}");
    let v = verify_and_analyze(&cfg, f.device, f.tip, &f.bundle, &f.intent).unwrap();
    assert!(v.analysis.findings.iter().any(|x| x.level == Level::Refuse(RefusalCode::UnknownDelegatecall)));
}

#[test]
fn pre_hegota_device_sees_the_migration_fail() {
    let f = load();
    let mut cfg = f.cfg.clone();
    cfg.hegota = None;
    assert_eq!(code(&f, &cfg), Some(RefusalCode::ExecutionFailed));
}
