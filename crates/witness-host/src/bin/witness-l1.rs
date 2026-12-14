//! PRD stretch S2: Witness with an L1 header anchor on a real consensus-layer devnet
//! (Kurtosis: geth + Lodestar, mainnet preset, 512-member sync committee).
//!
//! The device trusts no header-oracle key. It is provisioned with one beacon block root
//! (the checkpoint the user pins), checks the light-client bootstrap against it, and from
//! then on accepts a block only if 2/3 of the sync committee signed a beacon header
//! whose finalized execution payload is that block. Each assertion prints PASS/FAIL;
//! exits non-zero on any FAIL.
//!
//! witness-l1 --el URL --cl URL --faucet-key-file FILE [--out contracts/out]
//!            [--capture DIR] [--prefix l1-] [--spec osaka|prague] [--min-period N] [--quick]
//!            [--device local | tcp://127.0.0.1:7720 --buttons 127.0.0.1:7721]
//! witness-l1 --hello --device tcp://... --buttons ...   (print address, tip, L1 period)
//!
//! When the chain moves into a new sync-committee period (every ~3 minutes on a
//! minimal-preset devnet), the host fetches the `LightClientUpdate` for the device's
//! period and the device rotates its anchor, checking the update itself. Forged
//! updates are tried first and must be refused. On the Xous device the update goes
//! through the keyless verify process unchecked and is verified and persisted by
//! witness-signer.
//!
//! Devnet only. The faucet key is generated at runtime and never committed.

use alloy_primitives::{Address, B256, Bytes, U256};
use anyhow::{Result, anyhow, bail};
use std::time::{Duration, Instant};
use witness_core::analysis;
use witness_core::bundle::{Intent, ProofBundle, SignedHead};
use witness_core::device::{SignOutcome, verify_and_analyze};
use witness_core::header::decode_header;
use witness_core::lightclient::{self, CommitteeUpdate, L1Head};
use witness_core::policy::{EvmSpec, Allowlist, DeviceConfig};
use witness_core::refusal::RefusalCode;
use witness_host::beacon::{Beacon, header_rlp, l1_signed_head};
use witness_host::chain::{BlindWallet, Chain};
use witness_host::device::Device;
use witness_host::diff;
use witness_host::recorder::Recorder;

struct Tally {
    pass: u32,
    fail: u32,
}
impl Tally {
    fn check(&mut self, ok: bool, what: &str) {
        if ok {
            self.pass += 1;
            println!("  PASS  {what}");
        } else {
            self.fail += 1;
            println!("  FAIL  {what}");
        }
    }
}

fn arg(name: &str, default: &str) -> String {
    let a: Vec<String> = std::env::args().collect();
    a.iter().position(|x| x == name).and_then(|i| a.get(i + 1).cloned()).unwrap_or_else(|| default.to_string())
}

fn l1(h: &mut SignedHead) -> &mut L1Head {
    h.l1.as_mut().expect("L1 head")
}

fn refused_with(o: &SignOutcome, code: RefusalCode, needle: &str) -> bool {
    matches!(o, SignOutcome::Refused(r) if r.code == code && r.detail.contains(needle))
}

struct L1World {
    ch: Chain,
    beacon: Beacon,
    chain_id: u64,
    /// The host's mirror of the device config (its anchor rotates with the device's).
    cfg: std::cell::RefCell<DeviceConfig>,
    capture: Option<std::path::PathBuf>,
    prefix: String,
    rotations: std::cell::Cell<u32>,
}

fn sig_period(c: &DeviceConfig, h: &SignedHead) -> u64 {
    let a = c.l1.as_ref().expect("anchor");
    h.l1.as_ref().map_or(0, |u| u.signature_slot / a.slots_per_epoch / a.epochs_per_period)
}

impl L1World {
    /// Wait until the finalized execution block is at least `n`; return its head.
    fn finalized_at_least(&self, n: u64) -> Result<(SignedHead, u64)> {
        let t0 = Instant::now();
        loop {
            if let Ok((h, num)) = l1_signed_head(&self.beacon, &self.ch.rpc, self.chain_id)
                && num >= n
            {
                return Ok((h, num));
            }
            if t0.elapsed() > Duration::from_secs(1200) {
                bail!("finality did not reach block {n} in 20 minutes");
            }
            std::thread::sleep(Duration::from_secs(3));
        }
    }

    fn bundle(&self, dev: &Device, intent: &Intent, head: SignedHead) -> Result<ProofBundle> {
        let (hdr, hash) = decode_header(&head.header_rlp).map_err(|e| anyhow!("{e}"))?;
        let rec = Recorder::new(&self.ch.rpc, hdr.number, hash);
        let cfg = self.cfg.borrow();
        let env = witness_core::exec::SimEnv::for_device(&hdr, &cfg);
        let _ = analysis::analyze(&cfg, dev.address(), &env, intent, &rec);
        Ok(rec.bundle(head))
    }

    /// Bring the device's anchor to the sync-committee period that signed `head`, one
    /// period at a time. The first rotation also tries forged updates and a head from
    /// the next period before rotating; all must be refused.
    fn catch_up(&self, dev: &mut Device, t: &mut Tally, head: &SignedHead) -> Result<()> {
        loop {
            let (dp, want) = {
                let c = self.cfg.borrow();
                (c.l1.as_ref().expect("anchor").period, sig_period(&c, head))
            };
            if want <= dp {
                return Ok(());
            }
            println!("\n== ROTATION: the chain is in sync-committee period {want}, the device holds {dp} ==");
            let u = self.beacon.committee_update(dp)?;
            let first = self.rotations.get() == 0;
            if first {
                if let Some(dir) = &self.capture {
                    let fx = serde_json::json!({ "label": format!("{}rotation", self.prefix), "cfg": *self.cfg.borrow(), "update": u });
                    let p = dir.join(format!("{}rotation.json", self.prefix));
                    std::fs::write(&p, serde_json::to_vec_pretty(&fx)?)?;
                    println!("  host: saved fixture {}", p.display());
                }
                let probe = Intent::Account { nonce: 0, to: Address::ZERO, value: U256::ZERO, data: Bytes::new(), fees: self.ch.fees()? };
                let b = self.bundle(dev, &probe, head.clone())?;
                let o = dev.sign(&b, &probe, true)?;
                t.check(
                    refused_with(&o, RefusalCode::BadHeader, "needs the next committee"),
                    &format!("before rotating: a head signed by the period-{want} committee is REFUSED"),
                );
                let try_bad = |t: &mut Tally, what: &str, f: &dyn Fn(&mut CommitteeUpdate), needle: &str, dev: &mut Device| -> Result<()> {
                    let mut x = u.clone();
                    f(&mut x);
                    let r = dev.rotate_l1(&x)?;
                    let why = r.as_ref().err().map(|e| e.detail.clone()).unwrap_or_else(|| "ROTATED".into());
                    t.check(matches!(&r, Err(e) if e.detail.contains(needle)), &format!("forged rotation ({what}): REFUSED ({why})"));
                    Ok(())
                };
                try_bad(t, "one next-committee key swapped", &|x| x.next_pubkeys.swap(0, 1), "not in the attested state", dev)?;
                try_bad(t, "signature bit flipped", &|x| x.head.sync_signature.0[10] ^= 1, "does not verify", dev)?;
                try_bad(t, "under 2/3 participation", &|x| {
                    let n = x.head.sync_bits.len() * 8;
                    let mut bits = vec![0u8; n / 8];
                    for i in 0..(n * 300 / 512) {
                        bits[i / 8] |= 1 << (i % 8);
                    }
                    x.head.sync_bits = bits.into();
                }, "need 2/3", dev)?;
            }
            let r = dev.rotate_l1(&u)?;
            match r {
                Ok(p) => {
                    let mut c = self.cfg.borrow_mut();
                    let next = lightclient::rotate(c.l1.as_ref().unwrap(), &u).map_err(|e| anyhow!("host mirror: {e}"))?;
                    c.l1 = Some(next);
                    if dev.is_remote() {
                        // The device reports the anchor it now holds: it must be the one
                        // the host derived independently.
                        let held = dev.config()?.and_then(|c| c.l1);
                        t.check(held.as_ref() == c.l1.as_ref(), &format!(
                            "device reports its anchor: period {}, {} keys, same committee the host derived",
                            held.as_ref().map_or(0, |a| a.period),
                            held.as_ref().map_or(0, |a| a.committee.len())
                        ));
                    }
                    self.rotations.set(self.rotations.get() + 1);
                    t.check(p == dp + 1, &format!(
                        "device ROTATED to period {p}: next committee proven in a header finalized in period {dp}, signed by {}/{} of the old committee",
                        u.head.sync_bits.iter().map(|b| b.count_ones()).sum::<u32>(),
                        u.head.sync_bits.len() * 8
                    ));
                }
                Err(e) => {
                    t.check(false, &format!("rotation to period {} refused: {e}", dp + 1));
                    bail!("cannot continue without the next committee");
                }
            }
        }
    }

    fn capture(&self, label: &str, dev: &mut Device, intent: &Intent, bundle: &ProofBundle) -> Result<()> {
        if let Some(dir) = &self.capture {
            std::fs::create_dir_all(dir)?;
            let label = format!("{}{label}", self.prefix);
            let fx = serde_json::json!({
                "label": label, "cfg": *self.cfg.borrow(), "device": dev.address(), "tip": dev.tip()?,
                "intent": intent, "bundle": bundle,
            });
            let p = dir.join(format!("{label}.json"));
            std::fs::write(&p, serde_json::to_vec_pretty(&fx)?)?;
            println!("  host: saved fixture {}", p.display());
        }
        Ok(())
    }
}

fn connect() -> Result<Device> {
    let link = arg("--device", "tcp://127.0.0.1:7720");
    let buttons = arg("--buttons", "127.0.0.1:7721");
    println!("  connecting to the device: frames on {link}, button box on {buttons}");
    Device::connect(link.trim_start_matches("tcp://"), &buttons)
}

fn main() -> Result<()> {
    if std::env::args().any(|a| a == "--hello") {
        let mut d = connect()?;
        let cfg = d.config()?;
        let a = cfg.as_ref().and_then(|c| c.l1.as_ref());
        println!(
            "device {} tip {} l1-period {} committee {}",
            d.address(),
            d.tip()?,
            a.map_or("-".into(), |a| a.period.to_string()),
            a.map_or("-".into(), |a| a.committee_root.to_string())
        );
        return Ok(());
    }
    let el = arg("--el", "http://127.0.0.1:8545");
    let cl = arg("--cl", "http://127.0.0.1:4000");
    let ch = Chain::new(&el, arg("--out", "contracts/out"));
    let beacon = Beacon::new(&cl);
    let chain_id = ch.rpc.chain_id()?;
    let quick = std::env::args().any(|a| a == "--quick");
    let mut t = Tally { pass: 0, fail: 0 };
    let faucet_json: serde_json::Value = serde_json::from_slice(&std::fs::read(arg("--faucet-key-file", ""))?)?;
    let faucet = BlindWallet::from_hex(faucet_json["data"][0]["private_key"].as_str().ok_or_else(|| anyhow!("faucet key"))?)?;

    println!("== provisioning: pin a checkpoint, verify the light-client bootstrap ==");
    let net = beacon.network()?;
    // A fresh chain finalizes only genesis at first, and nodes serve no bootstrap for it:
    // wait for the first post-genesis finalized checkpoint.
    // --min-period: start from a checkpoint in that sync-committee period or later. On a
    // fresh devnet the node's stored update for the genesis period predates finality, so
    // a device anchored there could never rotate (it only takes finalized committees).
    let min_period: u64 = arg("--min-period", "0").parse()?;
    let waited = Instant::now();
    let (checkpoint, cp_slot, boot) = loop {
        let (root, slot) = beacon.finalized_root()?;
        if slot > 0 && slot / net.slots_per_epoch / net.epochs_per_period >= min_period {
            match beacon.bootstrap(root) {
                Ok(b) => break (root, slot, b),
                Err(e) => println!("  bootstrap for slot {slot} not served yet: {e}"),
            }
        }
        if waited.elapsed().as_secs() > 1200 {
            return Err(anyhow!("no finalized post-genesis checkpoint after 20 min"));
        }
        if waited.elapsed().as_secs() % 60 < 6 {
            println!("  waiting for a finalized checkpoint after genesis, in period >= {min_period} (finalized slot {slot})...");
        }
        std::thread::sleep(std::time::Duration::from_secs(6));
    };
    let t0 = Instant::now();
    let anchor = lightclient::bootstrap(
        checkpoint,
        &boot,
        net.genesis_validators_root,
        net.forks.clone(),
        net.slots_per_epoch,
        net.epochs_per_period,
        net.sync_committee_size,
    )
    .map_err(|e| anyhow!("{e}"))?;
    println!(
        "  checkpoint {checkpoint} (slot {cp_slot}) pinned by the user\n  genesis_validators_root {}\n  sync committee period {}: {} keys decompressed + subgroup-checked in {} ms",
        net.genesis_validators_root,
        anchor.period,
        anchor.committee.len(),
        t0.elapsed().as_millis()
    );
    let csize = net.sync_committee_size;
    t.check(anchor.committee.len() == csize, &format!("bootstrap accepted: {csize}-key sync committee proven in the checkpoint state"));
    let mut forged = boot.clone();
    forged.pubkeys[0] = forged.pubkeys[1];
    t.check(
        lightclient::bootstrap(checkpoint, &forged, net.genesis_validators_root, net.forks.clone(), net.slots_per_epoch, net.epochs_per_period, csize)
            .is_err(),
        "bootstrap with one swapped committee key REFUSED (not in the checkpoint state)",
    );

    println!("\n== setup: deploy the lock contracts from the faucet ==");
    let fees = ch.fees()?;
    let mut fnonce = ch.nonce(faucet.address())?;
    let mut deploy = |file: &str, name: &str, args: &[u8]| -> Result<Address> {
        let (code, _) = ch.artifact(file, name)?;
        let mut init = code.to_vec();
        init.extend_from_slice(args);
        let raw = faucet.sign_create(chain_id, fnonce, init.into(), 3_000_000, &fees)?;
        fnonce += 1;
        let r = ch.send_raw(&raw)?;
        r.contract.ok_or_else(|| anyhow!("{name} not deployed"))
    };
    let wassert = deploy("WitnessAssert.sol", "WitnessAssert", &[])?;
    let wacct = deploy("WitnessAccount.sol", "WitnessAccount", &B256::left_padding_from(wassert.as_slice()).0)?;
    println!("  WitnessAssert {wassert}\n  WitnessAccount {wacct}");

    let cfg = DeviceConfig {
        chain_id,
        oracle: Address::ZERO, // no oracle: L1 only
        allow: Allowlist {
            witness_account: wacct,
            witness_account_codehash: ch.code_hash(wacct)?,
            witness_assert: wassert,
            multisend: Address::ZERO,
            multisend_codehash: B256::ZERO,
            safe_singleton_codehash: B256::ZERO,
        },
        slippage_bps: 0,
        deadline_secs: 3600,
        l1: Some(anchor),
        hegota: None,
        // Kurtosis' default devnet starts at Fulu, so its execution layer runs Osaka.
        spec: match arg("--spec", "osaka").as_str() {
            "prague" => EvmSpec::Prague,
            _ => EvmSpec::Osaka,
        },
    };
    let mut dev = match arg("--device", "local").as_str() {
        "local" => Device::local(cfg.clone())?,
        _ => {
            let mut d = connect()?;
            d.provision(&cfg)?;
            println!("  provisioned over the frame protocol (L1 anchor, period {}), confirmed on the device", cfg.l1.as_ref().unwrap().period);
            d
        }
    };
    let dv = dev.address();
    let friend = Address::repeat_byte(0xF1);
    let r = ch.send_raw(&faucet.sign_1559(chain_id, fnonce, dv, U256::from(10u128.pow(19)), Bytes::new(), 21_000, &fees)?)?;
    fnonce += 1;
    println!("  device {dv} funded with 10 ETH in block {}", r.block);
    let w = L1World {
        ch,
        beacon,
        chain_id,
        cfg: cfg.into(),
        capture: std::env::args().position(|x| x == "--capture").and_then(|i| std::env::args().nth(i + 1)).map(Into::into),
        prefix: arg("--prefix", "l1-"),
        rotations: Default::default(),
    };
    let ch = &w.ch;

    println!("\n== waiting for that block to be FINALIZED (the device only accepts finalized L1 heads) ==");
    let t0 = Instant::now();
    let (head, n) = w.finalized_at_least(r.block)?;
    println!("  finalized execution block {n} after {} s", t0.elapsed().as_secs());
    w.catch_up(&mut dev, &mut t, &head)?;
    let early_head = head.clone();

    println!("\n== device: delegate to WitnessAccount, on an L1-verified bundle ==");
    let intent = Intent::Delegate7702 { nonce: ch.nonce(dv)?, auth_chain_id: chain_id, delegate: wacct, fees: fees.clone() };
    let bundle = w.bundle(&dev, &intent, head.clone())?;
    let tv = Instant::now();
    let v = verify_and_analyze(&w.cfg.borrow(), dv, 0, &bundle, &intent);
    let host_ms = tv.elapsed().as_millis();
    t.check(v.is_ok(), &format!("L1 bundle verified (sync committee + finality + execution branches + MPT) in {host_ms} ms on the host"));
    w.capture("delegation", &mut dev, &intent, &bundle)?;
    let fx = v.ok().map(|v| v.analysis.effects);
    let o = dev.sign(&bundle, &intent, true)?;
    let mut delegated_block = 0;
    if let SignOutcome::SignedTx { raw, .. } = &o {
        let r = ch.send_raw(raw)?;
        delegated_block = r.block;
        t.check(r.status && ch.rpc.code(dv)? == analysis::delegation_designator(wacct), "delegation signed by the device, mined");
        if let Some(fx) = fx {
            let m = diff::compare(&fx, &diff::actual(&ch.rpc, r.hash)?);
            for x in &m {
                println!("    mismatch: {x}");
            }
            t.check(m.is_empty(), "differential: simulated on L1-proven state = on-chain");
        }
    } else {
        t.check(false, &format!("delegation signed: {o:?}"));
    }
    let tip = dev.tip()?;

    println!("\n== ATTACKS on the header anchor (each sends the same delegation request) ==");
    let intent2 = Intent::Delegate7702 { nonce: ch.nonce(dv)?, auth_chain_id: chain_id, delegate: wacct, fees: fees.clone() };
    let mut attack = |t: &mut Tally, what: &str, f: &dyn Fn(&mut SignedHead), needle: &str| -> Result<()> {
        let mut h = head.clone();
        f(&mut h);
        let b = w.bundle(&dev, &intent2, h)?;
        let o = dev.sign(&b, &intent2, true)?;
        let why = match &o {
            SignOutcome::Refused(r) => r.detail.clone(),
            other => format!("{other:?}"),
        };
        t.check(refused_with(&o, RefusalCode::BadHeader, needle), &format!("{what}: REFUSED ({why})"));
        Ok(())
    };
    attack(&mut t, "forged sync-committee signature (one bit flipped)", &|h| l1(h).sync_signature.0[10] ^= 1, "signature does not verify")?;
    attack(
        &mut t,
        &format!("only {} of {csize} members signed", csize * 300 / 512),
        &|h| {
            let u = l1(h);
            let mut bits = vec![0u8; csize / 8];
            for i in 0..(csize * 300 / 512) {
                bits[i / 8] |= 1 << (i % 8);
            }
            u.sync_bits = bits.into();
        },
        "need 2/3",
    )?;
    attack(&mut t, "host lies about the finalized state root", &|h| l1(h).finalized.execution.state_root = B256::repeat_byte(0xEE), "execution payload not in beacon block")?;
    attack(&mut t, "host claims a newer attested beacon header", &|h| l1(h).attested.beacon.slot += 1, "")?;
    let latest = ch.rpc.call("eth_getBlockByNumber", serde_json::json!(["latest", false]))?;
    let latest_hash: B256 = latest["hash"].as_str().unwrap_or_default().parse()?;
    let latest_rlp = header_rlp(&ch.rpc, latest_hash)?;
    attack(&mut t, "unfinalized latest block passed off under a valid finality proof", &|h| h.header_rlp = latest_rlp.clone(), "not the finalized block")?;
    attack(&mut t, "L0-style head (oracle signature, no L1 proof)", &|h| h.l1 = None, "accepts only sync-committee")?;

    if quick {
        println!("\n  (--quick: skipping the second finality wait)");
    } else {
        println!("\n== waiting for the delegation to finalize, then an honest ETH send ==");
        let t0 = Instant::now();
        let (head2, n2) = w.finalized_at_least(delegated_block)?;
        println!("  finalized execution block {n2} after {} s", t0.elapsed().as_secs());
        w.catch_up(&mut dev, &mut t, &head2)?;
        let fb = ch.rpc.balance(friend)?;
        let send = Intent::Account { nonce: ch.nonce(dv)?, to: friend, value: U256::from(10u128.pow(18)), data: Bytes::new(), fees: fees.clone() };
        let b = w.bundle(&dev, &send, head2)?;
        w.capture("eth-send", &mut dev, &send, &b)?;
        let fx = verify_and_analyze(&w.cfg.borrow(), dv, 0, &b, &send).ok().map(|v| v.analysis.effects);
        let o = dev.sign(&b, &send, true)?;
        if let SignOutcome::SignedTx { raw, .. } = &o {
            let r = ch.send_raw(raw)?;
            t.check(r.status && ch.rpc.balance(friend)? == fb + U256::from(10u128.pow(18)), "1 ETH sent through the lock, on an L1-anchored view");
            if let Some(fx) = fx {
                let m = diff::compare(&fx, &diff::actual(&ch.rpc, r.hash)?);
                t.check(m.is_empty(), "differential: simulated = on-chain");
            }
        } else {
            t.check(false, &format!("ETH send signed: {o:?}"));
        }
        println!("\n== ATTACK: replay an older, genuine finality update ==");
        let stale = Intent::Account { nonce: ch.nonce(dv)?, to: friend, value: U256::from(1u64), data: Bytes::new(), fees: fees.clone() };
        let b = w.bundle(&dev, &stale, early_head.clone())?;
        let o = dev.sign(&b, &stale, true)?;
        if sig_period(&w.cfg.borrow(), &early_head) < w.cfg.borrow().l1.as_ref().unwrap().period {
            // the device has rotated past the old head's committee: refused before the tip check
            t.check(refused_with(&o, RefusalCode::BadHeader, "period"), "genuine but old L1 head REFUSED: signed by a past committee (device rotated)");
        } else {
            t.check(matches!(&o, SignOutcome::Refused(r) if r.code == RefusalCode::StaleHeader), &format!("genuine but old L1 head REFUSED: StaleHeader (device tip = block {})", dev.tip()?));
        }
    }
    let _ = (tip, fnonce);
    println!("  device rotated its sync committee {} time(s) during this run", w.rotations.get());

    println!("\n== RESULT: {} PASS, {} FAIL ==", t.pass, t.fail);
    if t.fail > 0 {
        std::process::exit(1);
    }
    Ok(())
}
