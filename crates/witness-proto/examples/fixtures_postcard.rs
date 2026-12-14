//! Convert the JSON fixtures to postcard for the bare-metal rv32 bench:
//! `cargo run -p witness-proto --example fixtures_postcard -- fixtures bench/rv32/data`
//! Each output is postcard((DeviceConfig, device, tip, Intent, ProofBundle)). Also writes
//! `expected-x86.txt`: keccak of postcard(VerifiedWire) as computed on this machine.

use alloy_primitives::Address;
use serde::Deserialize;
use witness_core::bundle::{Intent, ProofBundle};
use witness_core::policy::DeviceConfig;

#[derive(Deserialize)]
struct Fixture {
    cfg: DeviceConfig,
    device: Address,
    tip: u64,
    intent: Intent,
    bundle: ProofBundle,
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let (src, dst) = (std::path::Path::new(&a[1]), std::path::Path::new(&a[2]));
    std::fs::create_dir_all(dst).unwrap();
    let mut expected = String::new();
    for e in std::fs::read_dir(src).unwrap() {
        let p = e.unwrap().path();
        if p.extension().is_none_or(|x| x != "json") || p.to_string_lossy().contains("rotation") {
            continue; // rotation fixtures carry an update, not a request
        }
        let f: Fixture = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
        // What x86 computes, for the cross-architecture check in the rv32 bench.
        let v = witness_core::device::verify_and_analyze(&f.cfg, f.device, f.tip, &f.bundle, &f.intent)
            .map(|v| witness_core::wire::VerifiedWire::from_verified(&v));
        let wire_hash = alloy_primitives::keccak256(postcard::to_stdvec(&v).unwrap());
        expected.push_str(&format!("WIRE|{}|{wire_hash}
", p.file_stem().unwrap().to_string_lossy()));
        let bytes = postcard::to_stdvec(&(f.cfg, f.device, f.tip, f.intent, f.bundle)).unwrap();
        let out = dst.join(p.file_stem().unwrap()).with_extension("bin");
        std::fs::write(&out, &bytes).unwrap();
        println!("{} -> {} ({} bytes)", p.display(), out.display(), bytes.len());
    }
    std::fs::write(dst.join("expected-x86.txt"), &expected).unwrap();
    print!("{expected}");
}
