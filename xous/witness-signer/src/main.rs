//! The trusted Witness process.
//!
//! Holds the device key, the configuration (chain id, pinned header oracle, allowlist)
//! and the anti-rollback tip, whose coarse part lives in the one-way counter (reached
//! over IPC: `witness-owc-emu` in hosted mode, the `keystore` service on a Dabao).
//!
//! It takes requests only from `witness-verify`. For each signing request it renders
//! the screen itself from the structured effects and bounds, re-derives what to sign
//! from (intent, bounds, gas) and refuses if verify's plan differs, asks the user
//! through `witness-ui`, advances the tip (counter, then record) and only then signs.
//!
//! Hosted-mode state lives in `$WITNESS_STATE/signer` (key, tip MAC key, tip record,
//! config). On a Dabao the key and MAC key would be keystore slots.

use std::path::{Path, PathBuf};

use alloy_primitives::{Address, B256};
use alloy_signer_local::PrivateKeySigner;
use witness_core::device::{Decision, SignOutcome, Signer, Ui};
use witness_core::policy::{Allowlist, DeviceConfig};
use witness_core::refusal::Refusal;
use witness_core::screen::Screen;
use witness_core::tip::{Counter, TipStore};
use witness_proto::ipc::{self, SignerReq, SignerResp, UiReq, UiResp};
use witness_xous_api::{
    OWC_NAME, OWC_OK, SIGNER_NAME, SIGNER_OP_REQ, UI_BUF_LEN, UI_NAME, UI_OP_REQ, owc_op,
};

/// The hardware one-way counter, over Xous IPC.
struct XousCounter {
    cid: xous::CID,
}

impl XousCounter {
    fn call(&self, op: usize) -> Result<u64, String> {
        match xous::send_message(self.cid, xous::Message::new_blocking_scalar(op, 0, 0, 0, 0)) {
            Ok(xous::Result::Scalar2(OWC_OK, v)) => Ok(v as u64),
            other => Err(format!("one-way counter op {op} failed: {other:?}")),
        }
    }
}

impl Counter for XousCounter {
    fn read(&mut self) -> Result<u64, String> {
        self.call(owc_op::READ)
    }
    fn increment(&mut self) -> Result<u64, String> {
        self.call(owc_op::INCREMENT)
    }
}

/// The screen and buttons, owned by `witness-ui`.
struct XousUi {
    cid: xous::CID,
    page: xous::MemoryRange,
}

impl XousUi {
    fn call(&mut self, req: &UiReq) -> Option<UiResp> {
        {
            let buf: &mut [u8] = unsafe { self.page.as_slice_mut() };
            ipc::put(buf, req).ok()?;
        }
        xous::send_message(self.cid, xous::Message::new_lend_mut(UI_OP_REQ, self.page, None, None)).ok()?;
        let buf: &[u8] = unsafe { self.page.as_slice() };
        ipc::get(buf).ok()
    }
}

impl Ui for XousUi {
    fn show(&mut self, s: &Screen) {
        if self.call(&UiReq::Show(s.clone())).is_none() {
            log::error!("screen update failed");
        }
    }
    fn ask(&mut self, prompt: &str) -> Decision {
        // Anything but an explicit approve press is a reject.
        match self.call(&UiReq::Ask(prompt.into())) {
            Some(UiResp::Approve) => Decision::Approve,
            _ => Decision::Reject,
        }
    }
}

fn read_or_create_32(path: &Path, make: impl FnOnce() -> [u8; 32]) -> [u8; 32] {
    if let Ok(b) = std::fs::read(path)
        && let Ok(k) = <[u8; 32]>::try_from(b.as_slice())
    {
        return k;
    }
    let k = make();
    std::fs::write(path, k).expect("can't persist a device secret");
    k
}

fn unprovisioned() -> DeviceConfig {
    DeviceConfig {
        chain_id: 0,
        oracle: Address::ZERO,
        allow: Allowlist {
            witness_account: Address::ZERO,
            witness_account_codehash: B256::ZERO,
            witness_assert: Address::ZERO,
            multisend: Address::ZERO,
            multisend_codehash: B256::ZERO,
            safe_singleton_codehash: B256::ZERO,
        },
        slippage_bps: 0,
        deadline_secs: 0,
        l1: None,
        hegota: None,
        spec: Default::default(),
    }
}

fn provision_screen(c: &DeviceConfig) -> Screen {
    Screen {
        title: "PROVISION this device?".into(),
        lines: vec![
            format!("chain id        {}", c.chain_id),
            format!("header oracle   {}", c.oracle),
            format!("WitnessAccount  {}", c.allow.witness_account),
            format!("WitnessAssert   {}", c.allow.witness_assert),
            format!("MultiSend       {}", c.allow.multisend),
            format!("slippage {} bps, lock deadline {} s", c.slippage_bps, c.deadline_secs),
            "This cannot be changed later without wiping the device.".into(),
        ],
    }
}

fn describe(o: &SignOutcome) -> String {
    match o {
        SignOutcome::SignedTx { tx_hash, raw } => format!("SIGNED tx {tx_hash} ({} bytes)", raw.len()),
        SignOutcome::SafeSignature { safe_tx_hash, .. } => format!("SIGNED Safe tx {safe_tx_hash}"),
        SignOutcome::Refused(r) => format!("REFUSED {r}"),
        SignOutcome::Rejected => "REJECTED by the user".into(),
    }
}

struct State {
    signer: Signer<XousCounter>,
    provisioned: bool,
    cfg_path: PathBuf,
    ui: XousUi,
}

impl State {
    fn handle(&mut self, req: SignerReq) -> SignerResp {
        match req {
            SignerReq::Info => SignerResp::Info {
                address: self.signer.address(),
                tip: self.signer.tip.tip(),
                cfg: self.provisioned.then(|| self.signer.cfg.clone()),
            },
            SignerReq::Provision(cfg) => {
                if self.provisioned {
                    return SignerResp::Error("already provisioned".into());
                }
                self.ui.show(&provision_screen(&cfg));
                if self.ui.ask("provision?") != Decision::Approve {
                    return SignerResp::Error("provisioning rejected on the device".into());
                }
                if let Err(e) = std::fs::write(&self.cfg_path, serde_json::to_vec_pretty(&cfg).unwrap()) {
                    return SignerResp::Error(format!("can't persist config: {e}"));
                }
                log::info!("provisioned: chain {} oracle {}", cfg.chain_id, cfg.oracle);
                self.signer.cfg = cfg;
                self.provisioned = true;
                SignerResp::Provisioned
            }
            SignerReq::RotateL1(update) => {
                if !self.provisioned {
                    return SignerResp::Error("device not provisioned".into());
                }
                let before = self.signer.cfg.clone();
                let from = before.l1.as_ref().map(|a| a.period);
                match self.signer.rotate_l1(&update) {
                    Ok(p) => {
                        // Persist before acknowledging: write a temp file, then rename.
                        let tmp = self.cfg_path.with_extension("json.new");
                        let saved = std::fs::write(&tmp, serde_json::to_vec_pretty(&self.signer.cfg).unwrap())
                            .and_then(|_| std::fs::rename(&tmp, &self.cfg_path));
                        if let Err(e) = saved {
                            self.signer.cfg = before;
                            return SignerResp::Error(format!("can't persist the rotated committee: {e}"));
                        }
                        let n = self.signer.cfg.l1.as_ref().map_or(0, |a| a.committee.len());
                        self.ui.show(&Screen {
                            title: "SYNC COMMITTEE ROTATED".into(),
                            lines: vec![format!("period {} -> {p}: {n} keys, checked on this device", from.unwrap_or(0))],
                        });
                        log::info!("rotated L1 anchor: period {} -> {p}", from.unwrap_or(0));
                        SignerResp::Rotated(Ok(p))
                    }
                    Err(r) => {
                        log::info!("REFUSED rotation: {r}");
                        SignerResp::Rotated(Err(r))
                    }
                }
            }
            SignerReq::Decide { verified, intent } => {
                if !self.provisioned {
                    return SignerResp::Error("device not provisioned".into());
                }
                let out = match verified.and_then(|w| w.into_verified()) {
                    Ok(v) => self.signer.decide(&intent, &v.analysis, v.head_number, &mut self.ui),
                    Err(r) => {
                        self.ui.show(&Screen { title: "REFUSED".into(), lines: vec![r.to_string()] });
                        SignOutcome::Refused(r)
                    }
                };
                log::info!("{} (tip now block {})", describe(&out), self.signer.tip.tip());
                SignerResp::Outcome(out)
            }
        }
    }
}

fn main() -> ! {
    log_server::init_wait().unwrap();
    log::set_max_level(log::LevelFilter::Info);
    let xns = xous_names::XousNames::new().unwrap();
    // Connect to our own servers first: each admits exactly one connection.
    let owc = XousCounter { cid: xns.request_connection_blocking(OWC_NAME).expect("no one-way counter") };
    let ui_cid = xns.request_connection_blocking(UI_NAME).expect("no UI");
    let ui_page = xous::map_memory(None, None, UI_BUF_LEN, xous::MemoryFlags::R | xous::MemoryFlags::W).expect("ui buffer");
    let sid = xns.register_name(SIGNER_NAME, Some(1)).expect("can't register the signer");

    let dir = PathBuf::from(std::env::var("WITNESS_STATE").unwrap_or_else(|_| "/tmp/witness-xous".into())).join("signer");
    std::fs::create_dir_all(&dir).expect("state dir");
    let key = read_or_create_32(&dir.join("key"), || PrivateKeySigner::random().to_bytes().0);
    let key = PrivateKeySigner::from_bytes(&B256::from(key)).expect("bad device key");
    let mac_key = read_or_create_32(&dir.join("tip-mac-key"), || PrivateKeySigner::random().to_bytes().0);
    let shift = std::env::var("WITNESS_TIP_SHIFT").ok().and_then(|v| v.parse().ok()).unwrap_or(4);
    let tip = TipStore::open(owc, Some(dir.join("tip-record")), mac_key, shift).expect("tip store failed to open");

    let cfg_path = dir.join("config.json");
    let cfg: Option<DeviceConfig> = std::fs::read(&cfg_path).ok().and_then(|b| serde_json::from_slice(&b).ok());
    let provisioned = cfg.is_some();
    let signer = Signer::new(cfg.unwrap_or_else(unprovisioned), key, tip);
    log::info!(
        "signer up (PID {}): device {} tip block {} provisioned={provisioned}",
        xous::process::id(),
        signer.address(),
        signer.tip.tip()
    );
    let mut st = State { signer, provisioned, cfg_path, ui: XousUi { cid: ui_cid, page: ui_page } };

    loop {
        let mut msg = xous::receive_message(sid).unwrap();
        if msg.body.id() != SIGNER_OP_REQ {
            log::warn!("unknown signer opcode {}", msg.body.id());
            continue;
        }
        let Some(mem) = msg.body.memory_message_mut() else {
            log::warn!("signer opcode must be a mutable lend");
            continue;
        };
        let buf: &mut [u8] = unsafe { mem.buf.as_slice_mut() };
        let resp = match ipc::get::<SignerReq>(buf) {
            Ok(req) => st.handle(req),
            Err(e) => SignerResp::Error(format!("bad request: {e:?}")),
        };
        if ipc::put(buf, &resp).is_err() {
            ipc::put(buf, &SignerResp::Outcome(SignOutcome::Refused(Refusal::new(
                witness_core::RefusalCode::Malformed,
                "reply too large",
            ))))
            .ok();
        }
        drop(msg);
    }
}
