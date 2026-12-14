//! The untrusted Witness process: the host link.
//!
//! On a Dabao this owns the USB CDC serial port. In hosted mode a TCP socket stands
//! in for it (`WITNESS_USB_ADDR`, default `127.0.0.1:7720`).
//!
//! It links only the framing (no EVM, no message types, no key code), parses nothing,
//! and splits the byte stream on the 0x00 delimiter, lending each raw frame to
//! `witness-verify` and writing back the reply frame. Owning this process gets an
//! attacker exactly what owning the USB cable does.

use std::io::{BufReader, Write};
use std::net::TcpListener;

use witness_proto::{FrameError, FrameReader};
use witness_xous_api::{FRAME_BUF_LEN, VERIFY_NAME, VERIFY_OP_FRAME};

fn main() -> ! {
    log_server::init_wait().unwrap();
    log::set_max_level(log::LevelFilter::Info);
    let xns = xous_names::XousNames::new().unwrap();
    let verify = xns.request_connection_blocking(VERIFY_NAME).expect("no verify server");
    let mut page = xous::map_memory(None, None, FRAME_BUF_LEN, xous::MemoryFlags::R | xous::MemoryFlags::W)
        .expect("can't allocate the IPC buffer");

    let addr = std::env::var("WITNESS_USB_ADDR").unwrap_or_else(|_| "127.0.0.1:7720".into());
    let listener = TcpListener::bind(&addr).expect("can't bind the host link");
    log::info!("usb-io up (PID {}): host link on tcp {addr} (stands in for USB CDC serial)", xous::process::id());

    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        log::info!("host connected");
        let mut frames = FrameReader::new(BufReader::new(stream.try_clone().expect("clone socket")));
        let mut out = stream;
        loop {
            let raw = match frames.next_raw() {
                Ok(raw) => raw,
                Err(FrameError::Closed) | Err(FrameError::Io(_)) => break,
                Err(e) => {
                    log::warn!("dropping frame from host: {e}");
                    continue;
                }
            };
            {
                let buf: &mut [u8] = unsafe { page.as_slice_mut() };
                buf[..4].copy_from_slice(&(raw.len() as u32).to_le_bytes());
                buf[4..4 + raw.len()].copy_from_slice(&raw);
            }
            if let Err(e) = xous::send_message(verify, xous::Message::new_lend_mut(VERIFY_OP_FRAME, page, None, None)) {
                log::error!("verify unreachable: {e:?}");
                break;
            }
            let reply = {
                let buf: &[u8] = unsafe { page.as_slice() };
                let len = u32::from_le_bytes(buf[..4].try_into().unwrap()) as usize;
                buf[4..4 + len.min(FRAME_BUF_LEN - 4)].to_vec()
            };
            if out.write_all(&reply).and_then(|_| out.flush()).is_err() {
                break;
            }
        }
        log::info!("host disconnected");
    }
    unreachable!("listener closed")
}
