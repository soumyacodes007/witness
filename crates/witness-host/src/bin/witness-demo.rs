//! Witness demo on a local Anvil devnet (Prague). Every attack runs twice where it makes
//! sense: a blind wallet (loses), then Witness (refuses, or the lock reverts on-chain).
//! Each outcome is asserted; the process exits non-zero if any assertion fails.
//!
//! Usage: witness-demo [--rpc http://127.0.0.1:8545] [--out contracts/out]
//!                     [--device local | tcp://127.0.0.1:7720 --buttons 127.0.0.1:7721]
//!
//! Attack code here targets only contracts and keys this program deployed on its own
//! local devnet.

use alloy_primitives::{Address, B256, Bytes, U256, keccak256};
use alloy_signer_local::PrivateKeySigner;
use alloy_sol_types::SolCall;
use anyhow::{Result, anyhow};
use std::time::Instant;
use witness_core::abi;
use witness_core::analysis;
use witness_core::bundle::{Intent, SafeTxFields, SignedHead};
use witness_core::device::{SignOutcome, verify_and_analyze};
use witness_core::effects;
use witness_core::exec::{SimEnv, SimTx, simulate};
use witness_core::header::decode_header;
use witness_core::policy::{Allowlist, DeviceConfig, short};
use witness_core::refusal::RefusalCode;
use witness_core::screen::fmt_eth;
use witness_core::wrap;
use witness_core::db::{Overrides, StateSource};
use witness_host::chain::{BlindWallet, Chain, safe_signatures};
use witness_host::device::Device;
use witness_host::diff;
use witness_host::oracle::Oracle;
use witness_host::recorder::Recorder;
use witness_host::tamper::{Tamper, apply};

const ETH: u128 = 1_000_000_000_000_000_000;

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

struct World {
    ch: Chain,
    oracle: Oracle,
    cfg: DeviceConfig,
    chain_id: u64,
    /// When set, honest requests are saved as test fixtures (public chain data only).
    capture: Option<std::path::PathBuf>,
    next_label: std::cell::RefCell<Option<String>>,
    /// Effects the device computes on the last untampered bundle (for the differential check).
    last_fx: std::cell::RefCell<Option<effects::Effects>>,
}

impl World {
    fn capture_next(&self, label: &str) {
        *self.next_label.borrow_mut() = Some(label.to_string());
    }
}

impl World {
    /// Host: get the oracle head, run the device's analysis on an RPC recorder, ship the
    /// recorded proofs (optionally tampered, optionally on an old head).
    fn request(
        &self,
        dev: &mut Device,
        intent: &Intent,
        tamper: Option<Tamper>,
        stale: Option<&SignedHead>,
        approve: bool,
    ) -> Result<SignOutcome> {
        let head = match stale {
            Some(h) => h.clone(),
            None => self.oracle.signed_head()?,
        };
        let (hdr, hash) = decode_header(&head.header_rlp).map_err(|e| anyhow!("{e}"))?;
        let rec = Recorder::new(&self.ch.rpc, hdr.number, hash);
        let env = SimEnv::for_device(&hdr, &self.cfg);
        let t0 = Instant::now();
        let _host_preview = analysis::analyze(&self.cfg, dev.address(), &env, intent, &rec);
        let mut bundle = rec.bundle(head);
        if let (Some(dir), Some(label)) = (&self.capture, self.next_label.borrow_mut().take()) {
            std::fs::create_dir_all(dir)?;
            let fx = serde_json::json!({
                "label": label, "cfg": self.cfg, "device": dev.address(), "tip": dev.tip()?,
                "intent": intent, "bundle": bundle,
            });
            let p = dir.join(format!("{label}.json"));
            std::fs::write(&p, serde_json::to_vec_pretty(&fx)?)?;
            println!("  host: saved fixture {}", p.display());
        }
        *self.last_fx.borrow_mut() = None;
        if tamper.is_none() && stale.is_none() {
            // The device's own verify step on this exact bundle (pure function of the bundle).
            let v = verify_and_analyze(&self.cfg, dev.address(), 0, &bundle, intent);
            *self.last_fx.borrow_mut() = v.ok().map(|v| v.analysis.effects);
        }
        if let Some(t) = &tamper {
            let applied = apply(&mut bundle, t);
            println!("  host: TAMPERED bundle: {} (applied={applied})", t.describe());
        }
        let size = serde_json::to_vec(&bundle)?.len();
        println!(
            "  host: bundle for block {} = {} accounts, {} slots, {} code blobs ({} KiB as JSON), built in {} ms",
            hdr.number,
            bundle.accounts.len(),
            bundle.accounts.iter().map(|a| a.storage.len()).sum::<usize>(),
            bundle.codes.len(),
            size / 1024,
            t0.elapsed().as_millis()
        );
        let t1 = Instant::now();
        let out = dev.sign(&bundle, intent, approve)?;
        let via = if dev.is_remote() { " (Xous processes, over the frame link)" } else { "" };
        println!("  device{via}: verified + simulated + decided in {} ms", t1.elapsed().as_millis());
        Ok(out)
    }
}

/// Differential: the device's simulation on proven state vs the devnet's actual state
/// change for the included transaction (node prestateTracer diff + receipt logs).
fn differential(w: &World, t: &mut Tally, tx: B256, what: &str) -> Result<()> {
    let Some(fx) = w.last_fx.borrow_mut().take() else {
        t.check(false, &format!("differential {what}: no device effects recorded"));
        return Ok(());
    };
    let a = diff::actual(&w.ch.rpc, tx)?;
    let m = diff::compare(&fx, &a);
    for x in &m {
        println!("    mismatch: {x}");
    }
    t.check(
        m.is_empty(),
        &format!(
            "differential {what}: simulated = on-chain ({} slots, {} balances, {} Transfer logs)",
            a.storage.len(),
            a.balances.len(),
            a.transfers.len()
        ),
    );
    Ok(())
}

fn refused(o: &SignOutcome, code: RefusalCode) -> bool {
    matches!(o, SignOutcome::Refused(r) if r.code == code)
}

fn erc20_balance(ch: &Chain, token: Address, who: Address) -> Result<U256> {
    let out = ch.rpc.eth_call(token, &abi::balanceOfCall(who).abi_encode().into())?;
    Ok(U256::from_be_slice(&out[..32]))
}

fn arg(name: &str, default: &str) -> String {
    let a: Vec<String> = std::env::args().collect();
    a.iter().position(|x| x == name).and_then(|i| a.get(i + 1).cloned()).unwrap_or_else(|| default.to_string())
}

fn main() -> Result<()> {
    if std::env::args().any(|a| a == "--hello") {
        // Just ask a device who it is and what block it has seen (power-cycle checks).
        let link = arg("--device", "tcp://127.0.0.1:7720");
        let mut d = Device::connect(link.trim_start_matches("tcp://"), &arg("--buttons", "127.0.0.1:7721"))?;
        println!("hello: address {} tip {}", d.address(), d.tip()?);
        return Ok(());
    }
    let url = arg("--rpc", "http://127.0.0.1:8545");
    let out = arg("--out", "contracts/out");
    let ch = Chain::new(&url, out);
    let chain_id = ch.rpc.chain_id()?;
    let mut t = Tally { pass: 0, fail: 0 };
    let accts = ch.accounts()?;
    let (deployer, attacker, relayer) = (accts[0], accts[1], accts[2]);
    let friend = Address::repeat_byte(0xF1);

    println!("== setup: deploy on devnet (chain {chain_id}) ==");
    let usdc = ch.deploy(deployer, "Demo.sol", "MockUSDC", &[])?;
    let wassert = ch.deploy(deployer, "WitnessAssert.sol", "WitnessAssert", &[])?;
    let wacct = ch.deploy(deployer, "WitnessAccount.sol", "WitnessAccount", &B256::left_padding_from(wassert.as_slice()).0)?;
    let singleton = ch.deploy(deployer, "SafeL2.sol", "SafeL2", &[])?;
    let factory = ch.deploy(deployer, "SafeProxyFactory.sol", "SafeProxyFactory", &[])?;
    let multisend = ch.deploy(deployer, "MultiSendCallOnly.sol", "MultiSendCallOnly", &[])?;
    let trojan = ch.deploy(deployer, "Demo.sol", "BybitTrojan", &[])?;
    let backdoor = ch.deploy(deployer, "Demo.sol", "BybitBackdoor", &[])?;
    let sweeper = ch.deploy(deployer, "Demo.sol", "Sweeper7702", &[])?;
    let pad = |a: Address| B256::left_padding_from(a.as_slice()).0;
    let vimpl = ch.deploy(deployer, "Demo.sol", "VaultImpl", &pad(usdc))?;
    let vault = ch.deploy(deployer, "Demo.sol", "VaultProxy", &[pad(vimpl), pad(attacker)].concat())?;
    let evil = ch.deploy(deployer, "Demo.sol", "EvilVaultImpl", &[pad(usdc), pad(attacker)].concat())?;
    println!("  USDC {usdc}\n  WitnessAssert {wassert}\n  WitnessAccount {wacct}\n  Safe singleton {singleton}\n  MultiSendCallOnly {multisend}\n  Vault (EIP-1967 proxy, admin = attacker) {vault}");

    let oracle = Oracle::new(PrivateKeySigner::random(), &url, chain_id);
    let cfg = DeviceConfig {
        chain_id,
        oracle: oracle.address(),
        allow: Allowlist {
            witness_account: wacct,
            witness_account_codehash: ch.code_hash(wacct)?,
            witness_assert: wassert,
            multisend,
            multisend_codehash: ch.code_hash(multisend)?,
            safe_singleton_codehash: ch.code_hash(singleton)?,
        },
        slippage_bps: 0,
        deadline_secs: 3600,
        l1: None,
        hegota: None,
        spec: Default::default(),
    };
    let mut dev = match arg("--device", "local").as_str() {
        "local" => Device::local(cfg.clone())?,
        link => {
            let usb = link.trim_start_matches("tcp://");
            println!("  connecting to the device: frames on {usb}, button box on {}", arg("--buttons", "127.0.0.1:7721"));
            let mut d = Device::connect(usb, &arg("--buttons", "127.0.0.1:7721"))?;
            d.provision(&cfg)?;
            d
        }
    };
    let dv = dev.address();
    println!("  device address {dv} (key generated on the device)\n  header oracle {} (pinned on the device)", oracle.address());
    let capture = std::env::args().position(|x| x == "--capture").and_then(|i| std::env::args().nth(i + 1)).map(Into::into);
    let w = World { ch, oracle, cfg, chain_id, capture, next_label: Default::default(), last_fx: Default::default() };
    let ch = &w.ch;

    let b1 = BlindWallet::random();
    let b2 = BlindWallet::random();
    let b3 = BlindWallet::random();
    let victim = BlindWallet::random();
    let hundred = U256::from(100 * ETH);
    ch.set_balance(dv, hundred)?;
    ch.set_balance(victim.address(), hundred)?;

    let make_safe = |owners: Vec<Address>, salt: u64| -> Result<Address> {
        let setup: Bytes = abi::setupCall {
            _owners: owners,
            _threshold: U256::from(2),
            to: Address::ZERO,
            data: Bytes::new(),
            fallbackHandler: Address::ZERO,
            paymentToken: Address::ZERO,
            payment: U256::ZERO,
            paymentReceiver: Address::ZERO,
        }
        .abi_encode()
        .into();
        let call: Bytes = abi::createProxyWithNonceCall { _singleton: singleton, initializer: setup, saltNonce: U256::from(salt) }
            .abi_encode()
            .into();
        let ret = ch.rpc.eth_call(factory, &call)?;
        let safe = Address::from_slice(&ret[12..32]);
        ch.send(deployer, Some(factory), U256::ZERO, call)?;
        ch.set_balance(safe, hundred)?;
        ch.send(deployer, Some(usdc), U256::ZERO, abi::mintCall { to: safe, value: U256::from(1_000_000_000_000u64) }.abi_encode().into())?;
        Ok(safe)
    };
    let safe_w = make_safe(vec![dv, b1.address(), b2.address()], 1)?;
    let safe_b = make_safe(vec![b1.address(), b2.address(), b3.address()], 2)?;
    for who in [dv, victim.address()] {
        ch.send(deployer, Some(usdc), U256::ZERO, abi::mintCall { to: who, value: U256::from(1_000_000_000u64) }.abi_encode().into())?;
    }
    println!("  Safe protected by Witness (2-of-3: device + 2 blind signers) {safe_w}");
    println!("  Safe with blind signers only (baseline) {safe_b}");
    // a genuine header from now, kept by the "host" for the replay attack later
    let old_head = w.oracle.signed_head()?;

    println!("\n== setup: the device delegates its account to WitnessAccount (EIP-7702, allowlisted) ==");
    let fees = ch.fees()?;
    let o = w.request(
        &mut dev,
        &Intent::Delegate7702 { nonce: ch.nonce(dv)?, auth_chain_id: chain_id, delegate: wacct, fees: fees.clone() },
        None,
        None,
        true,
    )?;
    if let SignOutcome::SignedTx { raw, .. } = &o {
        let r = ch.send_raw(raw)?;
        t.check(r.status, "delegation tx mined");
        differential(&w, &mut t, r.hash, "delegation")?;
    }
    t.check(
        ch.rpc.code(dv)? == analysis::delegation_designator(wacct),
        "device account code = 0xef0100 || WitnessAccount",
    );

    println!("\n== setup: approve the vault (unlimited, as dApps ask) — device warns, double confirm ==");
    let approve_vault: Bytes = abi::approveCall { spender: vault, value: U256::MAX }.abi_encode().into();
    let o = w.request(
        &mut dev,
        &Intent::Account { nonce: ch.nonce(dv)?, to: usdc, value: U256::ZERO, data: approve_vault.clone(), fees: fees.clone() },
        None,
        None,
        true,
    )?;
    if let SignOutcome::SignedTx { raw, .. } = &o {
        let r = ch.send_raw(raw)?;
        t.check(r.status, "approve tx (wrapped in the lock) mined");
        differential(&w, &mut t, r.hash, "approve")?;
    } else {
        t.check(false, &format!("approve signed: {o:?}"));
    }
    let raw = victim.sign_1559(chain_id, ch.nonce(victim.address())?, usdc, U256::ZERO, approve_vault, 100_000, &fees)?;
    ch.send_raw(&raw)?;

    // ---------------------------------------------------------------- attack 1
    println!("\n== ATTACK 1: Bybit — the UI asks for a transfer, sends a DELEGATECALL that swaps the Safe's implementation ==");
    let bybit_data: Bytes = abi::transferCall { to: backdoor, value: U256::ZERO }.abi_encode().into();
    println!("  baseline: blind signers sign the safeTxHash they are shown");
    let stx = wrap::safe_tx(trojan, U256::ZERO, bybit_data.clone(), 1, U256::ZERO);
    let h = wrap::safe_tx_hash(chain_id, safe_b, &stx);
    let sigs = safe_signatures(vec![(b1.address(), b1.sign_safe_hash(h)?), (b2.address(), b2.sign_safe_hash(h)?)]);
    let r = ch.send(relayer, Some(safe_b), U256::ZERO, wrap::exec_transaction_calldata(&stx, sigs))?;
    t.check(r.status, "baseline: malicious Safe tx executed");
    ch.send(attacker, Some(safe_b), U256::ZERO, abi::sweepETHCall { to: attacker }.abi_encode().into())?;
    ch.send(attacker, Some(safe_b), U256::ZERO, abi::sweepERC20Call { token: usdc, to: attacker }.abi_encode().into())?;
    let (eth_b, usdc_b) = (ch.rpc.balance(safe_b)?, erc20_balance(ch, usdc, safe_b)?);
    println!("  baseline Safe after sweep: {} and {} USDC units", fmt_eth(eth_b), usdc_b);
    t.check(eth_b.is_zero() && usdc_b.is_zero(), "baseline: Safe DRAINED (ETH and USDC)");

    println!("  Witness: same transaction, device is one owner");
    w.capture_next("bybit-safe-delegatecall");
    let o = w.request(
        &mut dev,
        &Intent::SafeTx {
            safe: safe_w,
            tx: SafeTxFields { to: trojan, value: U256::ZERO, data: bybit_data, operation: 1, nonce: U256::ZERO },
            cosigners: vec![b1.address()],
        },
        None,
        None,
        true,
    )?;
    t.check(refused(&o, RefusalCode::UnknownDelegatecall), "Witness REFUSED: UnknownDelegatecall (and showed the implementation swap)");
    t.check(ch.rpc.balance(safe_w)? == hundred, "protected Safe still holds 100 ETH");
    t.check(
        ch.rpc.storage_at(safe_w, B256::ZERO)? == B256::left_padding_from(singleton.as_slice()),
        "protected Safe implementation unchanged",
    );

    // ---------------------------------------------------------------- attack 2
    println!("\n== ATTACK 2: \"claim airdrop\" dApp asks for an EIP-7702 delegation to a sweeper ==");
    let raw = victim.sign_delegation(chain_id, 0, ch.nonce(victim.address())?, sweeper, &fees)?;
    t.check(ch.send_raw(&raw)?.status, "baseline: blind wallet signed a chain_id=0 delegation to the sweeper");
    ch.send(attacker, Some(victim.address()), U256::ZERO, abi::sweepCall { token: Address::ZERO, to: attacker }.abi_encode().into())?;
    let vb = ch.rpc.balance(victim.address())?;
    println!("  baseline victim balance after sweep: {}", fmt_eth(vb));
    t.check(vb < U256::from(ETH), "baseline: victim account DRAINED");
    for (cid, code, what) in [
        (0u64, RefusalCode::AuthChainIdZero, "chain_id 0"),
        (chain_id, RefusalCode::DelegateNotAllowlisted, "unknown delegate"),
    ] {
        let o = w.request(
            &mut dev,
            &Intent::Delegate7702 { nonce: ch.nonce(dv)?, auth_chain_id: cid, delegate: sweeper, fees: fees.clone() },
            None,
            None,
            true,
        )?;
        t.check(refused(&o, code), &format!("Witness REFUSED delegation ({what}): {code:?}"));
    }

    // ---------------------------------------------------------------- attacks 3-4
    let send_usdc: Bytes = abi::transferCall { to: friend, value: U256::from(1_000_000u64) }.abi_encode().into();
    let usdc_intent = |n: u64| Intent::Account { nonce: n, to: usdc, value: U256::ZERO, data: send_usdc.clone(), fees: fees.clone() };
    println!("\n== ATTACK 3a: compromised RPC forges a balance in the proof bundle ==");
    let o = w.request(&mut dev, &usdc_intent(ch.nonce(dv)?), Some(Tamper::ForgeBalance { account: dv, add: U256::from(1000 * ETH) }), None, true)?;
    t.check(refused(&o, RefusalCode::BadProof), "Witness REFUSED: BadProof");
    println!("\n== ATTACK 3b: compromised RPC swaps in different bytecode for WitnessAccount ==");
    let (_, sweeper_code) = ch.artifact("Demo.sol", "Sweeper7702")?;
    let o = w.request(&mut dev, &usdc_intent(ch.nonce(dv)?), Some(Tamper::ForgeCode { account: wacct, code: sweeper_code }), None, true)?;
    t.check(refused(&o, RefusalCode::CodeHashMismatch), "Witness REFUSED: CodeHashMismatch");
    println!("\n== ATTACK 4: host hides a storage slot the transaction reads ==");
    let balance_slot = witness_core::db::mapping_slot_addr(dv, witness_core::db::slot_u64(1));
    let o = w.request(&mut dev, &usdc_intent(ch.nonce(dv)?), Some(Tamper::DropSlot { account: usdc, slot: balance_slot }), None, true)?;
    t.check(refused(&o, RefusalCode::MissingState), "Witness REFUSED: MissingState (fails closed)");

    // ---------------------------------------------------------------- attack 5
    println!("\n== ATTACK 5: host replays a genuine but OLD signed header ==");
    let o = w.request(&mut dev, &usdc_intent(ch.nonce(dv)?), None, Some(&old_head), true)?;
    t.check(refused(&o, RefusalCode::StaleHeader), &format!("Witness REFUSED: StaleHeader (device tip = block {})", dev.tip()?));

    // ---------------------------------------------------------------- attack 6
    println!("\n== ATTACK 6: TOCTOU — vault upgraded AFTER you sign, BEFORE inclusion ==");
    let deposit: Bytes = abi::depositCall { amount: U256::from(100_000_000u64) }.abi_encode().into();
    let v = victim.address();
    // the victim's account was swept in attack 2 and is delegated to the sweeper; use a fresh baseline user
    let user = BlindWallet::random();
    ch.set_balance(user.address(), hundred)?;
    ch.send(deployer, Some(usdc), U256::ZERO, abi::mintCall { to: user.address(), value: U256::from(1_000_000_000u64) }.abi_encode().into())?;
    let raw = user.sign_1559(chain_id, 0, usdc, U256::ZERO, abi::approveCall { spender: vault, value: U256::MAX }.abi_encode().into(), 100_000, &fees)?;
    ch.send_raw(&raw)?;
    let _ = v;
    {
        let head = w.oracle.signed_head()?;
        let (hdr, hash) = decode_header(&head.header_rlp).map_err(|e| anyhow!("{e}"))?;
        let rec = Recorder::new(&ch.rpc, hdr.number, hash);
        let env = SimEnv::from_header(&hdr, chain_id);
        let sim = simulate(rec.db(&Overrides::default()), &env, &SimTx { caller: user.address(), to: vault, value: U256::ZERO, data: deposit.clone(), nonce: Some(1) })
            .map_err(|e| anyhow!("{e:?}"))?;
        let fx = effects::extract(&sim, &rec).map_err(|e| anyhow!("{e}"))?;
        println!("  baseline: a plain simulation wallet sees USDC {:?} -> looks fine, signs", fx.token_deltas(user.address()));
    }
    let raw = user.sign_1559(chain_id, 1, vault, U256::ZERO, deposit.clone(), 200_000, &fees)?;
    ch.send(attacker, Some(vault), U256::ZERO, abi::upgradeToCall { newImpl: evil }.abi_encode().into())?;
    println!("  attacker upgrades the vault to EvilVaultImpl (block {})", ch.rpc.block_number()?);
    let r = ch.send_raw(&raw)?;
    let ub = erc20_balance(ch, usdc, user.address())?;
    println!("  baseline tx status={} user USDC after = {ub}", r.status);
    t.check(r.status && ub.is_zero(), "baseline: simulated-then-signed deposit DRAINED all 1000 USDC");
    ch.send(attacker, Some(vault), U256::ZERO, abi::upgradeToCall { newImpl: vimpl }.abi_encode().into())?;
    println!("  (attacker quietly restores the honest vault)");

    let before = erc20_balance(ch, usdc, dv)?;
    w.capture_next("vault-deposit");
    let o = w.request(
        &mut dev,
        &Intent::Account { nonce: ch.nonce(dv)?, to: vault, value: U256::ZERO, data: deposit.clone(), fees: fees.clone() },
        None,
        None,
        true,
    )?;
    let SignOutcome::SignedTx { raw, .. } = &o else {
        t.check(false, &format!("device signed the deposit: {o:?}"));
        return finish(t);
    };
    ch.send(attacker, Some(vault), U256::ZERO, abi::upgradeToCall { newImpl: evil }.abi_encode().into())?;
    println!("  attacker upgrades the vault to EvilVaultImpl AFTER the device signed (block {})", ch.rpc.block_number()?);
    let r = ch.send_raw(raw)?;
    let after = erc20_balance(ch, usdc, dv)?;
    println!("  Witness tx status={} (block {}), device USDC before={before} after={after}", r.status, r.block);
    t.check(!r.status, "Witness tx REVERTED on-chain (outcome lock)");
    t.check(after == before, "device USDC untouched");
    let replay = ch.rpc.call(
        "eth_call",
        serde_json::json!([{"from": dv, "to": dv, "data": wrap::execute_calldata(vec![abi::Call { to: vault, value: U256::ZERO, data: deposit.clone() }], &abi::Bounds {
            account: dv, floors: vec![abi::AssetFloor { token: usdc, minDelta: alloy_primitives::I256::try_from(-100_000_000i64).unwrap() }],
            caps: vec![], lockCode: true, lockSafeConfig: false, deadline: u64::MAX })}, "latest"]),
    );
    let why = match replay {
        Err(e) => {
            let s = e.to_string();
            match s.find("\"data\":\"").map(|i| &s[i + 8..]).and_then(|r| r.split('"').next()) {
                Some(hex) => effects::decode_revert(&hex.parse().unwrap_or_default()),
                None => s,
            }
        }
        Ok(v) => format!("no revert: {v}"),
    };
    println!("  why it reverted (replaying the lock against the upgraded vault): {why}");
    ch.send(attacker, Some(vault), U256::ZERO, abi::upgradeToCall { newImpl: vimpl }.abi_encode().into())?;

    // ---------------------------------------------------------------- honest flows
    println!("\n== HONEST: send 1 ETH from the device's account ==");
    let fb = ch.rpc.balance(friend)?;
    println!("  first the user changes their mind and presses REJECT:");
    let tip_before = dev.tip()?;
    let o = w.request(
        &mut dev,
        &Intent::Account { nonce: ch.nonce(dv)?, to: friend, value: U256::from(ETH), data: Bytes::new(), fees: fees.clone() },
        None,
        None,
        false,
    )?;
    t.check(o == SignOutcome::Rejected && dev.tip()? == tip_before, "REJECT press: nothing signed, tip not advanced");
    w.capture_next("honest-eth-send");
    let o = w.request(
        &mut dev,
        &Intent::Account { nonce: ch.nonce(dv)?, to: friend, value: U256::from(ETH), data: Bytes::new(), fees: fees.clone() },
        None,
        None,
        true,
    )?;
    if let SignOutcome::SignedTx { raw, .. } = &o {
        let r = ch.send_raw(raw)?;
        t.check(r.status && ch.rpc.balance(friend)? == fb + U256::from(ETH), "1 ETH arrived, exactly as shown");
        differential(&w, &mut t, r.hash, "ETH send")?;
    } else {
        t.check(false, &format!("honest send signed: {o:?}"));
    }

    println!("\n== HONEST: Safe pays 5000 USDC (device + one cosigner) ==");
    let pay: Bytes = abi::transferCall { to: friend, value: U256::from(5_000_000_000u64) }.abi_encode().into();
    w.capture_next("honest-safe-usdc");
    let o = w.request(
        &mut dev,
        &Intent::SafeTx {
            safe: safe_w,
            tx: SafeTxFields { to: usdc, value: U256::ZERO, data: pay, operation: 0, nonce: U256::ZERO },
            cosigners: vec![b1.address()],
        },
        None,
        None,
        true,
    )?;
    if let SignOutcome::SafeSignature { wrapped, safe_tx_hash, signature, .. } = &o {
        let stx = analysis::to_safe_tx(wrapped);
        let sigs = safe_signatures(vec![(dv, signature.clone()), (b1.address(), b1.sign_safe_hash(*safe_tx_hash)?)]);
        let fu = erc20_balance(ch, usdc, friend)?;
        let r = ch.send(relayer, Some(safe_w), U256::ZERO, wrap::exec_transaction_calldata(&stx, sigs))?;
        t.check(r.status && erc20_balance(ch, usdc, friend)? == fu + U256::from(5_000_000_000u64), "Safe paid 5000 USDC through the lock");
        differential(&w, &mut t, r.hash, "Safe payment")?;
    } else {
        t.check(false, &format!("Safe payment signed: {o:?}"));
    }
    let _ = keccak256([0u8]);
    let _ = short(&dv);
    finish(t)
}

fn finish(t: Tally) -> Result<()> {
    println!("\n== RESULT: {} PASS, {} FAIL ==", t.pass, t.fail);
    if t.fail > 0 {
        std::process::exit(1);
    }
    Ok(())
}
