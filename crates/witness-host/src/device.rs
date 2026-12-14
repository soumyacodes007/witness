//! The device as the host sees it: either the single-process [`Signer`] (tests, quick
//! demo) or a real device on a frame link, here the Witness Xous processes in hosted mode
//! (`witness-usb` on TCP, the button box on a second TCP port).

use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use alloy_primitives::Address;
use alloy_signer_local::PrivateKeySigner;
use anyhow::{Result, anyhow, bail};
use witness_core::bundle::{Intent, ProofBundle};
use witness_core::device::{Decision, SignOutcome, Signer, Ui};
use witness_core::policy::DeviceConfig;
use witness_core::screen::Screen;
use witness_core::tip::{MemCounter, TipStore};
use witness_proto::{Envelope, FrameReader, Request, Response, write_frame};

/// Print a device screen as a box, wrapping long lines under their indent.
pub fn print_screen(s: &Screen, tag: &str) {
    let w = 92;
    println!("  ┌{}┐", "─".repeat(w));
    let head = format!("{tag}: {}", s.title);
    println!("  │ {:<w2$}│", head, w2 = w - 1);
    for l in &s.lines {
        let indent = l.chars().take_while(|c| *c == ' ' || *c == '!').count();
        let chars: Vec<char> = l.chars().collect();
        let width = w - 2;
        let (mut i, mut first) = (0, true);
        while i < chars.len() {
            let pre = if first { String::new() } else { format!("{}    ", " ".repeat(indent)) };
            let take = width - pre.chars().count();
            let chunk: String = chars[i..(i + take).min(chars.len())].iter().collect();
            println!("  │ {:<w2$}│", format!("{pre}{chunk}"), w2 = w - 1);
            i += take;
            first = false;
        }
    }
    println!("  └{}┘", "─".repeat(w));
}

/// Stand-in screen + buttons for the in-process device. Presses as scripted.
pub struct PrintUi {
    pub approve: bool,
}

impl Ui for PrintUi {
    fn show(&mut self, s: &Screen) {
        print_screen(s, "DEVICE");
    }
    fn ask(&mut self, prompt: &str) -> Decision {
        let d = if self.approve { Decision::Approve } else { Decision::Reject };
        println!("  [button] {prompt} -> {d:?}");
        d
    }
}

pub struct Remote {
    out: TcpStream,
    frames: FrameReader<BufReader<TcpStream>>,
    next_id: u32,
    approve: Arc<AtomicBool>,
    address: Address,
}

pub enum Device {
    Local(Signer<MemCounter>),
    Remote(Remote),
}

/// The button box: mirrors the device screen and presses the buttons as the demo
/// script says. It never sees the request, only what the device's UI process shows.
fn button_box(addr: String, approve: Arc<AtomicBool>) -> Result<()> {
    let s = connect_retry(&addr)?;
    std::thread::spawn(move || {
        let mut r = BufReader::new(s.try_clone().expect("clone"));
        let mut w = s;
        let mut line = String::new();
        loop {
            line.clear();
            if r.read_line(&mut line).unwrap_or(0) == 0 {
                return;
            }
            let Ok(v) = serde_json::from_str::<serde_json::Value>(&line) else { continue };
            if let Some(scr) = v.get("show") {
                if let Ok(scr) = serde_json::from_value::<Screen>(scr.clone()) {
                    print_screen(&scr, "DEVICE (xous witness-ui)");
                }
                let _ = writeln!(w, "ok");
            } else if let Some(p) = v.get("ask").and_then(|p| p.as_str()) {
                let yes = approve.load(Ordering::SeqCst);
                println!("  [button box] {p} -> {}", if yes { "Approve" } else { "Reject" });
                let _ = writeln!(w, "{}", if yes { "approve" } else { "reject" });
            }
            let _ = w.flush();
        }
    });
    Ok(())
}

fn connect_retry(addr: &str) -> Result<TcpStream> {
    for _ in 0..100 {
        if let Ok(s) = TcpStream::connect(addr) {
            return Ok(s);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    bail!("can't reach {addr}")
}

impl Device {
    pub fn local(cfg: DeviceConfig) -> Result<Self> {
        let tip = TipStore::open(MemCounter(0), None, [0x11; 32], 4).map_err(|e| anyhow!(e))?;
        Ok(Device::Local(Signer::new(cfg, PrivateKeySigner::random(), tip)))
    }

    /// Connect to a device on `usb` (frames) with its button box on `buttons`.
    pub fn connect(usb: &str, buttons: &str) -> Result<Self> {
        let approve = Arc::new(AtomicBool::new(false));
        button_box(buttons.to_string(), approve.clone())?;
        let s = connect_retry(usb)?;
        let frames = FrameReader::new(BufReader::new(s.try_clone()?));
        let mut r = Remote { out: s, frames, next_id: 1, approve, address: Address::ZERO };
        match r.call(Request::Hello)? {
            Response::Info { address, .. } => r.address = address,
            other => bail!("unexpected hello reply {other:?}"),
        }
        Ok(Device::Remote(r))
    }

    pub fn is_remote(&self) -> bool {
        matches!(self, Device::Remote(_))
    }

    /// First-boot configuration (confirmed on the device). No-op for the local device,
    /// which is built with its config.
    pub fn provision(&mut self, cfg: &DeviceConfig) -> Result<()> {
        match self {
            Device::Local(_) => Ok(()),
            Device::Remote(r) => {
                r.approve.store(true, Ordering::SeqCst);
                match r.call(Request::Provision { cfg: cfg.clone() })? {
                    Response::Provisioned => Ok(()),
                    other => bail!("provisioning failed: {other:?}"),
                }
            }
        }
    }

    pub fn address(&self) -> Address {
        match self {
            Device::Local(s) => s.address(),
            Device::Remote(r) => r.address,
        }
    }

    pub fn tip(&mut self) -> Result<u64> {
        match self {
            Device::Local(s) => Ok(s.tip.tip()),
            Device::Remote(r) => match r.call(Request::Hello)? {
                Response::Info { tip, .. } => Ok(tip),
                other => bail!("unexpected hello reply {other:?}"),
            },
        }
    }

    /// The device's current configuration (its L1 anchor moves with each rotation).
    pub fn config(&mut self) -> Result<Option<witness_core::policy::DeviceConfig>> {
        match self {
            Device::Local(s) => Ok(Some(s.cfg.clone())),
            Device::Remote(r) => match r.call(Request::Hello)? {
                Response::Info { cfg, .. } => Ok(cfg),
                other => bail!("unexpected hello reply {other:?}"),
            },
        }
    }

    /// Move the device's L1 anchor to the next sync-committee period. The device checks
    /// the update itself (on Xous: in witness-signer, not in the keyless verify process).
    pub fn rotate_l1(&mut self, u: &witness_core::lightclient::CommitteeUpdate) -> Result<Result<u64, witness_core::refusal::Refusal>> {
        match self {
            Device::Local(s) => Ok(s.rotate_l1(u)),
            Device::Remote(r) => match r.call(Request::RotateL1 { update: Box::new(u.clone()) })? {
                Response::Rotated(res) => Ok(res),
                other => bail!("device error: {other:?}"),
            },
        }
    }

    pub fn sign(&mut self, bundle: &ProofBundle, intent: &Intent, approve: bool) -> Result<SignOutcome> {
        match self {
            Device::Local(s) => Ok(s.handle(bundle, intent, &mut PrintUi { approve })),
            Device::Remote(r) => {
                r.approve.store(approve, Ordering::SeqCst);
                match r.call(Request::Sign { bundle: bundle.clone(), intent: intent.clone() })? {
                    Response::Outcome(o) => Ok(o),
                    other => bail!("device error: {other:?}"),
                }
            }
        }
    }
}

impl Remote {
    fn call(&mut self, body: Request) -> Result<Response> {
        let id = self.next_id;
        self.next_id += 1;
        write_frame(&mut self.out, &Envelope::new(id, body))?;
        let env = self.frames.read_frame::<Response>().map_err(|e| anyhow!("device link: {e}"))?;
        if env.id != id {
            bail!("reply id {} for request {id}", env.id);
        }
        Ok(env.body)
    }
}
