//! S2 tests on real L1 bundles captured from a Kurtosis devnet (geth + lodestar, mainnet
//! preset, 512-member sync committee) by `WITNESS_CAPTURE=fixtures scripts/demo-l1.sh`.
//! The head is authenticated by the sync committee's BLS signature, not an oracle key.

use alloy_primitives::{Address, B256};
use serde::Deserialize;
use witness_core::RefusalCode;
use witness_core::bundle::{Intent, ProofBundle};
use witness_core::device::verify_and_analyze;
use witness_core::policy::DeviceConfig;

#[derive(Deserialize, Clone)]
struct Fixture {
    cfg: DeviceConfig,
    device: Address,
    tip: u64,
    intent: Intent,
    bundle: ProofBundle,
}

fn all() -> Vec<(String, Fixture)> {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures");
    let mut v: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.file_name().unwrap().to_string_lossy().starts_with("l1-"))
        .map(|p| (p.file_stem().unwrap().to_string_lossy().into_owned(), serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap()))
        .collect();
    v.sort_by(|a, b| a.0.cmp(&b.0));
    assert!(!v.is_empty(), "no fixtures/l1-*.json");
    v
}

fn refusal(f: &Fixture, b: &ProofBundle) -> Option<RefusalCode> {
    match verify_and_analyze(&f.cfg, f.device, f.tip, b, &f.intent) {
        Ok(v) => v.analysis.refusal().map(|r| r.code),
        Err(r) => Some(r.code),
    }
}

#[test]
fn l1_heads_verify_by_sync_committee() {
    for (name, f) in all() {
        assert!(f.cfg.l1.is_some() && f.bundle.head.l1.is_some(), "{name}");
        let v = verify_and_analyze(&f.cfg, f.device, f.tip, &f.bundle, &f.intent).unwrap_or_else(|r| panic!("{name}: {r}"));
        assert!(v.analysis.anchor.starts_with("L1"), "{name}: {}", v.analysis.anchor);
        assert!(v.analysis.refusal().is_none(), "{name}: {:?}", v.analysis.findings);
        assert!(v.analysis.plan.is_some(), "{name}");
    }
}

#[test]
fn tampered_l1_heads_are_refused() {
    for (name, f) in all() {
        let l1 = |b: &mut ProofBundle| b.head.l1.as_mut().unwrap().clone();
        let mut cases: Vec<(&str, ProofBundle)> = Vec::new();
        let mut b = f.bundle.clone();
        let mut h = l1(&mut b);
        h.sync_signature.0[10] ^= 1;
        b.head.l1 = Some(h);
        cases.push(("signature bit", b));
        let mut b = f.bundle.clone();
        let mut h = l1(&mut b);
        let mut bits = h.sync_bits.to_vec();
        for (i, x) in bits.iter_mut().enumerate() {
            if i >= 37 {
                *x = 0; // 296 of 512 signers left: below 2/3
            }
        }
        h.sync_bits = bits.into();
        b.head.l1 = Some(h);
        cases.push(("participants < 2/3", b));
        let mut b = f.bundle.clone();
        let mut h = l1(&mut b);
        h.finalized.execution.state_root = B256::repeat_byte(0x66);
        b.head.l1 = Some(h);
        cases.push(("finalized state_root", b));
        let mut b = f.bundle.clone();
        let mut h = l1(&mut b);
        h.attested.beacon.slot += 1;
        b.head.l1 = Some(h);
        cases.push(("attested slot", b));
        let mut b = f.bundle.clone();
        let mut h = l1(&mut b);
        h.finality_branch[0].0[0] ^= 1;
        b.head.l1 = Some(h);
        cases.push(("finality branch", b));
        let mut b = f.bundle.clone();
        b.head.l1 = None;
        cases.push(("no L1 proof", b));
        let mut b = f.bundle.clone();
        let mut rlp = b.head.header_rlp.to_vec();
        let n = rlp.len();
        rlp[n - 40] ^= 1; // a different execution header than the one the committee signed
        b.head.header_rlp = rlp.into();
        cases.push(("header rlp", b));
        for (what, b) in cases {
            let c = refusal(&f, &b);
            assert!(
                matches!(c, Some(RefusalCode::BadHeader) | Some(RefusalCode::Malformed)),
                "{name}/{what}: {c:?}"
            );
        }
    }
}

#[test]
fn an_oracle_signed_head_is_not_accepted_when_l1_is_pinned() {
    for (name, f) in all() {
        let mut b = f.bundle.clone();
        b.head.l1 = None;
        b.head.oracle_sig = vec![0u8; 65].into();
        assert_eq!(refusal(&f, &b), Some(RefusalCode::BadHeader), "{name}");
    }
}

#[test]
fn l1_bundles_simulate_under_osaka_the_devnets_fork() {
    for (name, mut f) in all() {
        f.cfg.spec = witness_core::policy::EvmSpec::Osaka;
        let v = verify_and_analyze(&f.cfg, f.device, f.tip, &f.bundle, &f.intent).unwrap_or_else(|r| panic!("{name}: {r}"));
        assert!(v.analysis.refusal().is_none() && v.analysis.plan.is_some(), "{name}: {:?}", v.analysis.findings);
        assert_eq!(v.analysis.env.spec, witness_core::policy::EvmSpec::Osaka);
    }
}
