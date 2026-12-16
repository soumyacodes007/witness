//! The Witness one-way counter service, for Xous hosted mode.
//!
//! Exposes exactly what the hardware does: read, and increment by one. There is no
//! opcode to set or decrease the value.
//!
//! Two backends:
//! - **Real Dabao** (`WITNESS_OWC_DEVICE=/dev/ttyACM0`, `WITNESS_OWC_INDEX=201..=254`):
//!   every READ and INCREMENT goes over USB to a physical Baochip-1x one-way counter in
//!   RRAM (`fg owc <n>` / `fg owcinc <n>` in the FrostGuard firmware). Nothing on the
//!   host can lower it.
//! - **Emulated** (default): the value lives in a file so it survives a "power cycle"
//!   (the whole Xous instance exiting).

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use witness_xous_api::{OWC_ERR, OWC_NAME, OWC_OK, owc_op};

fn durable_write(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    let mut f = std::fs::File::create(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)
}

/// A physical one-way counter on a Dabao, reached over its USB CDC serial REPL.
struct Dabao {
    port: std::fs::File,
    index: u32,
}

impl Dabao {
    fn open(dev: &str, index: u32) -> Result<Self, String> {
        if !(201..=254).contains(&index) {
            return Err(format!("WITNESS_OWC_INDEX {index} outside the spare range 201..=254"));
        }
        // Raw tty, no echo; reads return after 0.2 s with whatever arrived.
        let ok = std::process::Command::new("stty")
            .args(["-F", dev, "raw", "-echo", "min", "0", "time", "2"])
            .status()
            .map_err(|e| format!("stty: {e}"))?;
        if !ok.success() {
            return Err(format!("stty failed on {dev}"));
        }
        let port = std::fs::OpenOptions::new().read(true).write(true).open(dev).map_err(|e| format!("{dev}: {e}"))?;
        Ok(Self { port, index })
    }

    /// Send one REPL command and return the value from `FG OK owc <n> <value>`.
    fn call(&mut self, cmd: &str) -> Result<u32, String> {
        let mut junk = [0u8; 4096];
        while matches!(self.port.read(&mut junk), Ok(n) if n > 0) {}
        self.port.write_all(format!("{cmd} {}\r", self.index).as_bytes()).map_err(|e| e.to_string())?;
        let (mut buf, start) = (Vec::new(), Instant::now());
        while start.elapsed() < Duration::from_secs(5) {
            let mut chunk = [0u8; 1024];
            let n = self.port.read(&mut chunk).map_err(|e| e.to_string())?;
            buf.extend_from_slice(&chunk[..n]);
            for line in String::from_utf8_lossy(&buf).lines() {
                if let Some(rest) = line.strip_prefix("FG OK owc ") {
                    let mut it = rest.split_whitespace();
                    let idx: u32 = it.next().and_then(|s| s.parse().ok()).ok_or("bad reply")?;
                    let val: u32 = it.next().and_then(|s| s.parse().ok()).ok_or("bad reply")?;
                    return if idx == self.index { Ok(val) } else { Err(format!("reply for counter {idx}")) };
                }
                if let Some(err) = line.strip_prefix("FG ERR ") {
                    return Err(err.trim().to_string());
                }
            }
        }
        Err("no reply from the Dabao".into())
    }
}

enum Backend {
    Dabao(Dabao),
    File { path: PathBuf, value: u32 },
}

impl Backend {
    fn read(&mut self) -> Result<u32, String> {
        match self {
            Backend::Dabao(d) => d.call("fg owc"),
            Backend::File { value, .. } => Ok(*value),
        }
    }
    fn increment(&mut self) -> Result<u32, String> {
        match self {
            Backend::Dabao(d) => d.call("fg owcinc"),
            Backend::File { path, value } => {
                let next = value.checked_add(1).ok_or("counter exhausted")?;
                durable_write(path, &next.to_le_bytes()).map_err(|e| e.to_string())?;
                *value = next;
                Ok(next)
            }
        }
    }
}

fn main() -> ! {
    log_server::init_wait().unwrap();
    log::set_max_level(log::LevelFilter::Info);
    let xns = xous_names::XousNames::new().unwrap();
    let sid = xns.register_name(OWC_NAME, Some(1)).expect("can't register the counter server");

    let mut backend = match std::env::var("WITNESS_OWC_DEVICE") {
        Ok(dev) => {
            let index = std::env::var("WITNESS_OWC_INDEX").ok().and_then(|s| s.parse().ok()).unwrap_or(201);
            match Dabao::open(&dev, index) {
                Ok(d) => Backend::Dabao(d),
                Err(e) => panic!("real one-way counter unavailable: {e}"),
            }
        }
        Err(_) => {
            let dir =
                PathBuf::from(std::env::var("WITNESS_STATE").unwrap_or_else(|_| "/tmp/witness-xous".into())).join("owc");
            std::fs::create_dir_all(&dir).expect("state dir");
            let path = dir.join("counter.bin");
            let value = std::fs::read(&path)
                .ok()
                .and_then(|b| <[u8; 4]>::try_from(b.as_slice()).ok())
                .map(u32::from_le_bytes)
                .unwrap_or(0);
            Backend::File { path, value }
        }
    };
    let what = match &backend {
        Backend::Dabao(d) => format!("REAL Baochip-1x one-way counter #{} on the Dabao over USB", d.index),
        Backend::File { .. } => "emulated (file)".to_string(),
    };
    let v = backend.read().expect("one-way counter read failed");
    log::info!("one-way counter up (PID {}): value {v} [{what}]", xous::process::id());

    loop {
        let msg = xous::receive_message(sid).unwrap();
        let (status, out) = match msg.body.id() {
            owc_op::READ => match backend.read() {
                Ok(v) => (OWC_OK, v),
                Err(e) => {
                    log::error!("counter read failed: {e}");
                    (OWC_ERR, 0)
                }
            },
            owc_op::INCREMENT => {
                let before = backend.read().unwrap_or(0);
                match backend.increment() {
                    Ok(next) => {
                        log::info!("one-way counter {before} -> {next} [{what}]");
                        (OWC_OK, next)
                    }
                    Err(e) => {
                        log::error!("counter increment failed: {e}");
                        (OWC_ERR, before)
                    }
                }
            }
            other => {
                log::warn!("unknown counter opcode {other}");
                (OWC_ERR, 0)
            }
        };
        if msg.body.is_blocking() {
            xous::return_scalar2(msg.sender, status, out as usize).ok();
        }
    }
}
