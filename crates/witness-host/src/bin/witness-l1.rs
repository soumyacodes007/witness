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
//!            [--capture DIR] [--quick]
//!
//! Devnet only. The faucet key is generated at runtime and never committed.

use alloy_primitives::{Address, B256, Bytes, U256};
use anyhow::{Result, anyhow, bail};
use std::time::{Duration, Instant};
use witness_core::analysis;
use witness_core::bundle::{Intent, ProofBundle, SignedHead};
use witness_core::device::{SignOutcome, verify_and_analyze};
use witness_core::header::decode_header;
use witness_core::lightclient::{self, L1Head};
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
    cfg: DeviceConfig,
    capture: Option<std::path::PathBuf>,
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
        let env = witness_core::exec::SimEnv::for_device(&hdr, &self.cfg);
        let _ = analysis::analyze(&self.cfg, dev.address(), &env, intent, &rec);
        Ok(rec.bundle(head))
    }

    fn capture(&self, label: &str, dev: &mut Device, intent: &Intent, bundle: &ProofBundle) -> Result<()> {
        if let Some(dir) = &self.capture {
            std::fs::create_dir_all(dir)?;
            let fx = serde_json::json!({
                "label": label, "cfg": self.cfg, "device": dev.address(), "tip": dev.tip()?,
                "intent": intent, "bundle": bundle,
            });
            let p = dir.join(format!("{label}.json"));
            std::fs::write(&p, serde_json::to_vec_pretty(&fx)?)?;
            println!("  host: saved fixture {}", p.display());
        }
        Ok(())
    }
}

fn main() -> Result<()> {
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
    let waited = Instant::now();
    let (checkpoint, cp_slot, boot) = loop {
        let (root, slot) = beacon.finalized_root()?;
        if slot > 0 {
            match beacon.bootstrap(root) {
                Ok(b) => break (root, slot, b),
                Err(e) => println!("  bootstrap for slot {slot} not served yet: {e}"),
            }
        }
        if waited.elapsed().as_secs() > 1200 {
            return Err(anyhow!("no finalized post-genesis checkpoint after 20 min"));
        }
        if slot == 0 && waited.elapsed().as_secs() % 60 < 6 {
            println!("  waiting for the first finalized checkpoint after genesis...");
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
    )
    .map_err(|e| anyhow!("{e}"))?;
    println!(
        "  checkpoint {checkpoint} (slot {cp_slot}) pinned by the user\n  genesis_validators_root {}\n  sync committee period {}: {} keys decompressed + subgroup-checked in {} ms",
        net.genesis_validators_root,
        anchor.period,
        anchor.committee.len(),
        t0.elapsed().as_millis()
    );
    t.check(anchor.committee.len() == 512, "bootstrap accepted: 512-key sync committee proven in the checkpoint state");
    let mut forged = boot.clone();
    forged.pubkeys[0] = forged.pubkeys[1];
    t.check(
        lightclient::bootstrap(checkpoint, &forged, net.genesis_validators_root, net.forks.clone(), net.slots_per_epoch, net.epochs_per_period)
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
    let mut dev = Device::local(cfg.clone())?;
    let dv = dev.address();
    let friend = Address::repeat_byte(0xF1);
    let r = ch.send_raw(&faucet.sign_1559(chain_id, fnonce, dv, U256::from(10u128.pow(19)), Bytes::new(), 21_000, &fees)?)?;
    fnonce += 1;
    println!("  device {dv} funded with 10 ETH in block {}", r.block);
    let w = L1World { ch, beacon, chain_id, cfg, capture: std::env::args().position(|x| x == "--capture").and_then(|i| std::env::args().nth(i + 1)).map(Into::into) };
    let ch = &w.ch;

    println!("\n== waiting for that block to be FINALIZED (the device only accepts finalized L1 heads) ==");
    let t0 = Instant::now();
    let (head, n) = w.finalized_at_least(r.block)?;
    println!("  finalized execution block {n} after {} s", t0.elapsed().as_secs());
    let early_head = head.clone();

    println!("\n== device: delegate to WitnessAccount, on an L1-verified bundle ==");
    let intent = Intent::Delegate7702 { nonce: ch.nonce(dv)?, auth_chain_id: chain_id, delegate: wacct, fees: fees.clone() };
    let bundle = w.bundle(&dev, &intent, head.clone())?;
    let tv = Instant::now();
    let v = verify_and_analyze(&w.cfg, dv, 0, &bundle, &intent);
    let host_ms = tv.elapsed().as_millis();
    t.check(v.is_ok(), &format!("L1 bundle verified (sync committee + finality + execution branches + MPT) in {host_ms} ms on the host"));
    w.capture("l1-delegation", &mut dev, &intent, &bundle)?;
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
        "only 300 of 512 members signed",
        &|h| {
            let u = l1(h);
            let mut bits = vec![0u8; 64];
            for i in 0..300 {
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
        let fb = ch.rpc.balance(friend)?;
        let send = Intent::Account { nonce: ch.nonce(dv)?, to: friend, value: U256::from(10u128.pow(18)), data: Bytes::new(), fees: fees.clone() };
        let b = w.bundle(&dev, &send, head2)?;
        w.capture("l1-eth-send", &mut dev, &send, &b)?;
        let fx = verify_and_analyze(&w.cfg, dv, 0, &b, &send).ok().map(|v| v.analysis.effects);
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
        t.check(matches!(&o, SignOutcome::Refused(r) if r.code == RefusalCode::StaleHeader), &format!("genuine but old L1 head REFUSED: StaleHeader (device tip = block {})", dev.tip()?));
    }
    let _ = (tip, fnonce);

    println!("\n== RESULT: {} PASS, {} FAIL ==", t.pass, t.fail);
    if t.fail > 0 {
        std::process::exit(1);
    }
    Ok(())
}
