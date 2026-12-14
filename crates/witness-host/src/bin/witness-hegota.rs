//! S4: Hegota (EIP-7851 + EIP-8141, drafts) on the device. The device's EVM runs
//! `SETSELFDELEGATE` (0xA7), so "your ECDSA key is disabled FOREVER" is a simulated
//! effect the policy rules on, not a guess from calldata:
//!
//!   - migrating into the pinned post-quantum account, keyed by the user's own leanSig
//!     key (from a LeanKey device), is a PERMANENT warning with a double confirm;
//!   - the same call with someone else's PQ key, or into any other code, is refused
//!     (PermanentLockout): one signature would hand the account away for good.
//!
//! No chain runs EIP-7851 yet (Anvil, geth and reth reject 0xA7), so nothing here is
//! broadcast: the proofs come from a Prague Anvil devnet and the device simulates the
//! next block with the Hegota opcode switched on.
//!
//! Usage: witness-hegota --rpc http://127.0.0.1:8545 --pq-pubkey-hex <leanSig pubkey hex>
//!                       [--pq-params lean32]   (LeanKey parameter set, shown and recorded)
//!                       [--device local | tcp://127.0.0.1:7720 --buttons 127.0.0.1:7721]

use alloy_primitives::{Address, B256, Bytes, U256, hex, keccak256};
use alloy_signer_local::PrivateKeySigner;
use alloy_sol_types::{SolCall, sol};
use anyhow::{Result, anyhow};
use witness_core::analysis;
use witness_core::bundle::{Intent, ProofBundle};
use witness_core::device::{SignOutcome, verify_and_analyze};
use witness_core::exec::SimEnv;
use witness_core::header::decode_header;
use witness_core::policy::{Allowlist, DeviceConfig, Hegota, short};
use witness_core::refusal::RefusalCode;
use witness_host::chain::Chain;
use witness_host::device::Device;
use witness_host::oracle::Oracle;
use witness_host::recorder::Recorder;

sol! {
    function migrateToPQ(address migrator, bytes32 pqKey, address pqAccount);
}

const ETH: u128 = 1_000_000_000_000_000_000;
/// PUSH4 0x600035a7 PUSH1 0 MSTORE PUSH1 4 PUSH1 28 RETURN -> runtime
/// PUSH1 0 CALLDATALOAD SETSELFDELEGATE
const MIGRATOR_INIT: &str = "63600035a76000526004601cf3";
/// Same runtime plus a trailing STOP: identical behaviour, different code hash.
const ROGUE_MIGRATOR_INIT: &str = "64600035a7006000526005601bf3";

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

fn refused(o: &SignOutcome, code: RefusalCode) -> bool {
    matches!(o, SignOutcome::Refused(r) if r.code == code)
}

/// Host: oracle head, record the proofs the device's analysis touches, ship the bundle.
fn bundle_for(ch: &Chain, oracle: &Oracle, cfg: &DeviceConfig, device: Address, intent: &Intent) -> Result<ProofBundle> {
    let head = oracle.signed_head()?;
    let (hdr, hash) = decode_header(&head.header_rlp).map_err(|e| anyhow!("{e}"))?;
    let rec = Recorder::new(&ch.rpc, hdr.number, hash);
    let env = SimEnv::for_device(&hdr, cfg);
    let _ = analysis::analyze(cfg, device, &env, intent, &rec);
    let b = rec.bundle(head);
    println!(
        "  host: bundle for block {} = {} accounts, {} slots, {} code blobs",
        hdr.number,
        b.accounts.len(),
        b.accounts.iter().map(|a| a.storage.len()).sum::<usize>(),
        b.codes.len()
    );
    Ok(b)
}

fn main() -> Result<()> {
    let url = arg("--rpc", "http://127.0.0.1:8545");
    let ch = Chain::new(&url, arg("--out", "contracts/out"));
    let chain_id = ch.rpc.chain_id()?;
    let mut t = Tally { pass: 0, fail: 0 };
    let pk_hex = arg("--pq-pubkey-hex", "");
    let pq_pubkey = hex::decode(pk_hex.trim()).map_err(|e| anyhow!("--pq-pubkey-hex: {e}"))?;
    if pq_pubkey.is_empty() {
        return Err(anyhow!("--pq-pubkey-hex is required (the user's leanSig public key)"));
    }
    let pq_key = keccak256(&pq_pubkey);
    let pq_params = arg("--pq-params", "unknown");
    let accts = ch.accounts()?;
    let (deployer, attacker) = (accts[0], accts[1]);

    println!("== setup: deploy on devnet (chain {chain_id}) ==");
    let wassert = ch.deploy(deployer, "WitnessAssert.sol", "WitnessAssert", &[])?;
    let wacct = ch.deploy(deployer, "WitnessAccount.sol", "WitnessAccount", &B256::left_padding_from(wassert.as_slice()).0)?;
    let pq_account = ch.deploy(deployer, "WitnessPQAccount.sol", "WitnessPQAccount", &[])?;
    let rogue_pq_account = ch.deploy(deployer, "WitnessPQAccount.sol", "WitnessPQAccount", &[])?;
    let raw_deploy = |init: &str| -> Result<Address> {
        let r = ch.send(deployer, None, U256::ZERO, Bytes::from(hex::decode(init)?))?;
        r.contract.ok_or_else(|| anyhow!("raw deploy failed"))
    };
    let migrator = raw_deploy(MIGRATOR_INIT)?;
    let rogue_migrator = raw_deploy(ROGUE_MIGRATOR_INIT)?;
    t.check(ch.rpc.code(migrator)? == Bytes::from(hex::decode("600035a7")?), "migrator runtime = PUSH1 0 CALLDATALOAD SETSELFDELEGATE (0xA7)");
    println!(
        "  WitnessAccount {wacct}\n  WitnessPQAccount {pq_account} (pinned)\n  migrator {migrator} (pinned)\n  user's leanSig pubkey ({} bytes, LeanKey params {pq_params}) -> key id {pq_key}",
        pq_pubkey.len()
    );

    let oracle = Oracle::new(PrivateKeySigner::random(), &url, chain_id);
    let allow = Allowlist {
        witness_account: wacct,
        witness_account_codehash: ch.code_hash(wacct)?,
        witness_assert: wassert,
        multisend: Address::ZERO,
        multisend_codehash: B256::ZERO,
        safe_singleton_codehash: B256::ZERO,
    };
    let cfg = DeviceConfig {
        chain_id,
        oracle: oracle.address(),
        allow,
        slippage_bps: 0,
        deadline_secs: 3600,
        l1: None,
        hegota: Some(Hegota {
            pq_key,
            pq_account,
            pq_account_codehash: ch.code_hash(pq_account)?,
            migrator,
            migrator_codehash: ch.code_hash(migrator)?,
        }),
        spec: Default::default(), // Anvil --hardfork prague
    };
    let mut dev = match arg("--device", "local").as_str() {
        "local" => Device::local(cfg.clone())?,
        link => {
            let mut d = Device::connect(link.trim_start_matches("tcp://"), &arg("--buttons", "127.0.0.1:7721"))?;
            d.provision(&cfg)?;
            d
        }
    };
    let dv = dev.address();
    ch.set_balance(dv, U256::from(10 * ETH))?;
    ch.mine(1)?; // anvil_setBalance changes state without a block: seal it under a header
    println!("  device address {dv}");

    println!("\n== setup: the device delegates its account to WitnessAccount (EIP-7702) ==");
    let fees = ch.fees()?;
    let intent = Intent::Delegate7702 { nonce: ch.nonce(dv)?, auth_chain_id: chain_id, delegate: wacct, fees: fees.clone() };
    let b = bundle_for(&ch, &oracle, &cfg, dv, &intent)?;
    match dev.sign(&b, &intent, true)? {
        SignOutcome::SignedTx { raw, .. } => t.check(ch.send_raw(&raw)?.status, "delegation tx mined"),
        o => t.check(false, &format!("delegation signed: {o:?}")),
    }
    t.check(ch.rpc.code(dv)? == analysis::delegation_designator(wacct), "device account code = 0xef0100 || WitnessAccount");

    let migrate = |pq: B256, to: Address, via: Address| -> Result<Intent> {
        let data: Bytes = migrateToPQCall { migrator: via, pqKey: pq, pqAccount: to }.abi_encode().into();
        Ok(Intent::Account { nonce: ch.nonce(dv)?, to: dv, value: U256::ZERO, data, fees: fees.clone() })
    };

    println!("\n== 1. honest migration: into the pinned PQ account, with YOUR leanSig key ==");
    let intent = migrate(pq_key, pq_account, migrator)?;
    let b = bundle_for(&ch, &oracle, &cfg, dv, &intent)?;
    if let Some(dir) = std::env::args().position(|x| x == "--capture").and_then(|i| std::env::args().nth(i + 1)) {
        let fx = serde_json::json!({
            "label": "hegota-migrate", "cfg": cfg, "device": dv, "tip": dev.tip()?, "intent": intent, "bundle": b,
            "pq_pubkey_hex": pk_hex.trim(), "pq_params": pq_params,
        });
        let p = std::path::Path::new(&dir).join("hegota-migrate.json");
        std::fs::write(&p, serde_json::to_vec_pretty(&fx)?)?;
        println!("  host: saved fixture {}", p.display());
    }
    let v = verify_and_analyze(&cfg, dv, 0, &b, &intent).map_err(|e| anyhow!("{e}"))?;
    let dc = &v.analysis.effects.delegation_changes;
    t.check(
        dc.len() == 1 && dc[0].account == dv && dc[0].delegate == pq_account && dc[0].pq_key == pq_key,
        "device EVM ran SETSELFDELEGATE: effect = account -> 0xef0101 || WitnessPQAccount, key id = yours",
    );
    t.check(
        v.analysis.effects.code_changes.is_empty(),
        "code is unchanged during the tx (EIP-7851 defers the write), so the lock's code check still holds",
    );
    let tip0 = dev.tip()?;
    let o = dev.sign(&b, &intent, false)?;
    t.check(o == SignOutcome::Rejected && dev.tip()? == tip0, "REJECT at the PERMANENT warning: nothing signed");
    let o = dev.sign(&b, &intent, true)?;
    t.check(matches!(o, SignOutcome::SignedTx { .. }), "double-confirmed: device signed the locked migration (not broadcast: no chain runs 0xA7 yet)");

    println!("\n== 2. same call, attacker's PQ key: permanent lockout ==");
    let mut evil_pk = pq_pubkey.clone();
    evil_pk[0] ^= 1;
    let intent = migrate(keccak256(&evil_pk), pq_account, migrator)?;
    let b = bundle_for(&ch, &oracle, &cfg, dv, &intent)?;
    let o = dev.sign(&b, &intent, true)?;
    t.check(refused(&o, RefusalCode::PermanentLockout), "Witness REFUSED: PermanentLockout (PQ key is not yours)");

    println!("\n== 3. into another PQ account (same code, attacker's address) ==");
    let intent = migrate(pq_key, rogue_pq_account, migrator)?;
    let b = bundle_for(&ch, &oracle, &cfg, dv, &intent)?;
    let o = dev.sign(&b, &intent, true)?;
    t.check(refused(&o, RefusalCode::PermanentLockout), "Witness REFUSED: PermanentLockout (unknown delegate)");

    println!("\n== 4. into the attacker's EOA (an empty delegate bricks the account) ==");
    let intent = migrate(pq_key, attacker, migrator)?;
    let b = bundle_for(&ch, &oracle, &cfg, dv, &intent)?;
    let o = dev.sign(&b, &intent, true)?;
    t.check(refused(&o, RefusalCode::PermanentLockout), "Witness REFUSED: PermanentLockout (delegate has no code)");

    println!("\n== 5. through an unpinned migrator (same opcode, other code hash) ==");
    let intent = migrate(pq_key, pq_account, rogue_migrator)?;
    let b = bundle_for(&ch, &oracle, &cfg, dv, &intent)?;
    let o = dev.sign(&b, &intent, true)?;
    t.check(refused(&o, RefusalCode::UnknownDelegatecall), "Witness REFUSED: UnknownDelegatecall");

    println!("\n== 6. control: a pre-Hegota device (no 0xA7) on the honest bundle ==");
    let intent = migrate(pq_key, pq_account, migrator)?;
    let b = bundle_for(&ch, &oracle, &cfg, dv, &intent)?;
    let mut pre = cfg.clone();
    pre.hegota = None;
    let r = verify_and_analyze(&pre, dv, 0, &b, &intent).map(|v| v.analysis.refusal());
    t.check(
        matches!(&r, Ok(Some(x)) if x.code == RefusalCode::ExecutionFailed),
        &format!("without EIP-7851 the opcode halts and the migration fails: {:?}", r.as_ref().ok().and_then(|x| x.as_ref()).map(|x| x.code)),
    );
    let o = dev.sign(&b, &intent, true)?;
    t.check(matches!(o, SignOutcome::SignedTx { .. }), "Hegota device still signs the honest migration on a fresh head");
    println!("  (device {} tip now {})", short(&dv), dev.tip()?);

    println!("\n== result: {} PASS, {} FAIL ==", t.pass, t.fail);
    if t.fail > 0 {
        std::process::exit(1);
    }
    Ok(())
}
