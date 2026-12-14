//! Emulated bao1x one-way counter, for Xous hosted mode.
//!
//! Exposes exactly what the hardware does: read, and increment by one. There is no
//! opcode to set or decrease the value. The value lives in a file so it survives a
//! "power cycle" (the whole Xous instance exiting).

use std::io::Write;
use std::path::{Path, PathBuf};

use witness_xous_api::{OWC_ERR, OWC_NAME, OWC_OK, owc_op};

fn durable_write(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    let mut f = std::fs::File::create(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)
}

fn main() -> ! {
    log_server::init_wait().unwrap();
    log::set_max_level(log::LevelFilter::Info);
    let xns = xous_names::XousNames::new().unwrap();
    let sid = xns.register_name(OWC_NAME, Some(1)).expect("can't register the counter server");

    let dir = PathBuf::from(std::env::var("WITNESS_STATE").unwrap_or_else(|_| "/tmp/witness-xous".into())).join("owc");
    std::fs::create_dir_all(&dir).expect("state dir");
    let path = dir.join("counter.bin");
    let mut value = std::fs::read(&path)
        .ok()
        .and_then(|b| <[u8; 4]>::try_from(b.as_slice()).ok())
        .map(u32::from_le_bytes)
        .unwrap_or(0);
    log::info!("one-way counter up (PID {}): value {value}", xous::process::id());

    loop {
        let msg = xous::receive_message(sid).unwrap();
        let (status, out) = match msg.body.id() {
            owc_op::READ => (OWC_OK, value),
            owc_op::INCREMENT => match value.checked_add(1) {
                Some(next) => match durable_write(&path, &next.to_le_bytes()) {
                    Ok(()) => {
                        log::info!("one-way counter {value} -> {next}");
                        value = next;
                        (OWC_OK, value)
                    }
                    Err(e) => {
                        log::error!("counter write failed: {e}");
                        (OWC_ERR, value)
                    }
                },
                None => (OWC_ERR, value),
            },
            other => {
                log::warn!("unknown counter opcode {other}");
                (OWC_ERR, value)
            }
        };
        if msg.body.is_blocking() {
            xous::return_scalar2(msg.sender, status, out as usize).ok();
        }
    }
}
