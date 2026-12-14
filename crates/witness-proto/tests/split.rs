//! The hosted-mode split (verify process → IPC → signer process) must behave exactly
//! like the single-process device, and the signer must not trust the verify
//! process's plan.

use alloy_primitives::{Address, Bytes, I256};
use alloy_sol_types::SolValue;
use witness_core::abi::Bounds;
use alloy_signer_local::PrivateKeySigner;
use serde::Deserialize;
use witness_core::bundle::{Intent, ProofBundle};
use witness_core::device::{Decision, SignOutcome, Signer, Ui, verify_and_analyze};
use witness_core::policy::DeviceConfig;
use witness_core::refusal::RefusalCode;
use witness_core::screen::Screen;
use witness_core::tip::{MemCounter, TipStore};
use witness_core::wire::{PlanWire, VerifiedWire};
use witness_proto::ipc::{self, BufError, SignerReq};
use witness_proto::{Envelope, FrameError, FrameReader, MAX_FRAME, Request, decode_frame, encode_frame};

#[derive(Deserialize)]
struct Fixture {
    cfg: DeviceConfig,
    device: Address,
    tip: u64,
    intent: Intent,
    bundle: ProofBundle,
}

const ALL: [&str; 4] = ["honest-eth-send", "honest-safe-usdc", "vault-deposit", "bybit-safe-delegatecall"];

fn load(name: &str) -> Fixture {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures").join(format!("{name}.json"));
    serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap()
}

#[derive(Default)]
struct Rec {
    screens: Vec<Screen>,
    asks: Vec<String>,
}
impl Ui for Rec {
    fn show(&mut self, s: &Screen) {
        self.screens.push(s.clone());
    }
    fn ask(&mut self, p: &str) -> Decision {
        self.asks.push(p.into());
        Decision::Approve
    }
}

fn signer(cfg: &DeviceConfig, key: &PrivateKeySigner) -> Signer<MemCounter> {
    Signer::new(cfg.clone(), key.clone(), TipStore::open(MemCounter(0), None, [7; 32], 4).unwrap())
}

/// What witness-verify sends, pushed through a real IPC buffer and decoded by the signer.
fn through_ipc(f: &Fixture) -> SignerReq {
    let verified = verify_and_analyze(&f.cfg, f.device, f.tip, &f.bundle, &f.intent)
        .map(|v| Box::new(VerifiedWire::from_verified(&v)));
    let mut page = vec![0u8; 64 * 4096];
    ipc::put(&mut page, &SignerReq::Decide { verified, intent: f.intent.clone() }).unwrap();
    ipc::get(&page).unwrap()
}

#[test]
fn split_device_matches_single_process_device_byte_for_byte() {
    let key = PrivateKeySigner::random();
    for name in ALL {
        let f = load(name);
        // Single process: the analysis object goes straight to decide().
        let v1 = verify_and_analyze(&f.cfg, f.device, f.tip, &f.bundle, &f.intent).unwrap();
        let mut ui1 = Rec::default();
        let one = signer(&f.cfg, &key).decide(&f.intent, &v1.analysis, v1.head_number, &mut ui1);

        let SignerReq::Decide { verified, intent } = through_ipc(&f) else { unreachable!() };
        let v = verified.expect("honest fixtures and the Bybit one all verify").into_verified().unwrap();
        let mut ui2 = Rec::default();
        let two = signer(&f.cfg, &key).decide(&intent, &v.analysis, v.head_number, &mut ui2);

        assert_eq!(one, two, "{name}: outcome");
        assert_eq!(ui1.screens, ui2.screens, "{name}: screen");
        assert_eq!(ui1.asks, ui2.asks, "{name}: button prompts");
        if name.starts_with("bybit") {
            assert!(matches!(two, SignOutcome::Refused(ref r) if r.code == RefusalCode::UnknownDelegatecall), "{name}: {two:?}");
        } else {
            assert!(matches!(two, SignOutcome::SignedTx { .. } | SignOutcome::SafeSignature { .. }), "{name}: {two:?}");
        }
    }
}

#[test]
fn signer_refuses_a_plan_the_verify_process_made_up() {
    let key = PrivateKeySigner::random();
    for name in ["honest-eth-send", "vault-deposit", "honest-safe-usdc"] {
        let f = load(name);
        let SignerReq::Decide { verified, intent } = through_ipc(&f) else { unreachable!() };
        let mut w = *verified.unwrap();
        // A compromised verify process swaps the calldata / Safe tx for its own.
        w.plan = Some(match w.plan.take().unwrap() {
            PlanWire::Account { nonce, gas, fees, .. } => {
                PlanWire::Account { nonce, gas, fees, calldata: Bytes::from_static(b"\xde\xad\xbe\xef") }
            }
            PlanWire::Safe { safe, hash, safe_tx } => {
                let mut tx = safe_tx.to_vec();
                tx[63] ^= 1; // last byte of `to` (word 0 is the tuple offset)
                PlanWire::Safe { safe, safe_tx: tx.into(), hash }
            }
            other => other,
        });
        let v = w.into_verified().unwrap();
        let mut ui = Rec::default();
        let out = signer(&f.cfg, &key).decide(&intent, &v.analysis, v.head_number, &mut ui);
        assert!(matches!(out, SignOutcome::Refused(ref r) if r.code == RefusalCode::Malformed), "{name}: {out:?}");
        assert!(ui.asks.is_empty(), "{name}: must refuse before asking the user");
    }
}

#[test]
fn signer_refuses_bounds_that_do_not_match_the_plan() {
    let key = PrivateKeySigner::random();
    let f = load("vault-deposit");
    let SignerReq::Decide { verified, intent } = through_ipc(&f) else { unreachable!() };
    let mut w = *verified.unwrap();
    // Loosen the floor without touching the plan: the screen (rendered from these
    // bounds) would then not describe the transaction that gets signed.
    let mut b = Bounds::abi_decode(&w.bounds.take().unwrap()).unwrap();
    b.floors[1].minDelta = b.floors[1].minDelta * I256::try_from(10).unwrap();
    let b = b.abi_encode();
    w.bounds = Some(b.into());
    let v = w.into_verified().unwrap();
    let mut ui = Rec::default();
    let out = signer(&f.cfg, &key).decide(&intent, &v.analysis, v.head_number, &mut ui);
    assert!(matches!(out, SignOutcome::Refused(ref r) if r.code == RefusalCode::Malformed), "{out:?}");
    assert!(ui.asks.is_empty());
}

#[test]
fn sign_requests_round_trip_as_frames_and_fit() {
    let mut wire = vec![0u8];
    let mut sizes = vec![];
    for (i, name) in ALL.iter().enumerate() {
        let f = load(name);
        let env = Envelope::new(i as u32, Request::Sign { bundle: f.bundle, intent: f.intent });
        let fr = encode_frame(&env);
        sizes.push((name, fr.len()));
        assert!(fr.len() < MAX_FRAME / 4, "{name}: {} bytes", fr.len());
        wire.extend(fr);
    }
    eprintln!("frame sizes: {sizes:?}");
    let mut r = FrameReader::new(&wire[..]);
    for (i, name) in ALL.iter().enumerate() {
        let f = load(name);
        let got = r.read_frame::<Request>().unwrap();
        assert_eq!(got.id, i as u32);
        assert_eq!(got.body, Request::Sign { bundle: f.bundle, intent: f.intent });
    }
    assert!(matches!(r.read_frame::<Request>(), Err(FrameError::Closed)));
}

#[test]
fn corrupt_and_oversized_frames_are_rejected_and_the_stream_resyncs() {
    let a = encode_frame(&Envelope::new(1, Request::Hello));
    let mut bad = a.clone();
    let i = (1..bad.len() - 1).find(|&i| bad[i] != 0x40).unwrap();
    bad[i] ^= 0x40;
    let mut wire = bad;
    wire.extend(vec![1u8; MAX_FRAME + 10]);
    wire.push(0);
    wire.extend(encode_frame(&Envelope::new(2, Request::Hello)));
    let mut r = FrameReader::new(&wire[..]);
    assert!(r.read_frame::<Request>().is_err());
    assert!(matches!(r.read_frame::<Request>(), Err(FrameError::TooLarge)));
    assert_eq!(r.read_frame::<Request>().unwrap().id, 2);

    let mut env = encode_frame(&Envelope { version: 9, id: 1, body: Request::Hello });
    env.pop();
    assert!(matches!(decode_frame::<Request>(&env), Err(FrameError::Version(9))));
}

#[test]
fn ipc_buffers_are_bounds_checked() {
    let mut page = vec![0u8; 4096];
    page[..4].copy_from_slice(&(5000u32).to_le_bytes());
    assert_eq!(ipc::get::<SignerReq>(&page), Err(BufError::Length));
    let f = load("honest-safe-usdc");
    let big = SignerReq::Decide { verified: Err(witness_core::Refusal::new(RefusalCode::Malformed, "x".repeat(5000))), intent: f.intent };
    assert_eq!(ipc::put(&mut page, &big), Err(BufError::TooLarge));
}

#[derive(Deserialize)]
struct RotationFixture {
    cfg: DeviceConfig,
    update: witness_core::lightclient::CommitteeUpdate,
}

/// v2: the sync-committee rotation crosses the frame link and the verify→signer IPC
/// buffer unchanged, and only the signer's own check decides whether the anchor moves.
#[test]
fn rotation_crosses_frames_and_ipc_and_the_signer_checks_it() {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/l1-minimal-rotation.json");
    let f: RotationFixture = serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap();
    let from = f.cfg.l1.as_ref().unwrap().period;

    let mut fr = encode_frame(&Envelope::new(7, Request::RotateL1 { update: Box::new(f.update.clone()) }));
    assert!(fr.len() < MAX_FRAME / 4, "{} bytes", fr.len());
    fr.pop(); // the 0x00 delimiter
    let Request::RotateL1 { update } = decode_frame::<Request>(&fr).unwrap().body else { panic!("not a rotation") };
    // A v1 device must reject the frame, not misparse it.
    let mut old = encode_frame(&Envelope { version: 1, id: 7, body: Request::RotateL1 { update: update.clone() } });
    old.pop();
    assert!(matches!(decode_frame::<Request>(&old), Err(FrameError::Version(1))));

    let key = PrivateKeySigner::random();
    let mut page = vec![0u8; 64 * 4096];
    let mut forged = update.clone();
    forged.next_pubkeys.swap(0, 1);
    for (u, ok) in [(forged, false), (update, true)] {
        ipc::put(&mut page, &SignerReq::RotateL1(u)).unwrap();
        let SignerReq::RotateL1(u) = ipc::get(&page).unwrap() else { panic!("not a rotation") };
        let mut s = signer(&f.cfg, &key);
        let r = s.rotate_l1(&u);
        assert_eq!(r.is_ok(), ok, "{r:?}");
        let now = s.cfg.l1.as_ref().unwrap().period;
        assert_eq!(now, if ok { from + 1 } else { from }, "a refused update must leave the anchor alone");
    }
}
