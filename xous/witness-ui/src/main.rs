//! The Witness screen and buttons.
//!
//! Only `witness-signer` can reach this server. On a Dabao it drives the OLED and the
//! two buttons. In hosted mode the screen goes to the Xous log and to a "button box"
//! client on TCP (`WITNESS_BUTTONS_ADDR`, default `127.0.0.1:7721`), one JSON object
//! per line: `{"show": Screen}` (the client answers `ok` once drawn) or
//! `{"ask": prompt}` (the client answers `approve` or `reject`). No client, a closed socket or any other answer is a
//! reject.

use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};

use witness_core::screen::Screen;
use witness_proto::ipc::{self, UiReq, UiResp};
use witness_xous_api::{UI_NAME, UI_OP_REQ};

struct Buttons {
    listener: TcpListener,
    client: Option<(BufReader<TcpStream>, TcpStream)>,
}

impl Buttons {
    fn connect(&mut self, block: bool) {
        if self.client.is_some() {
            return;
        }
        self.listener.set_nonblocking(!block).ok();
        if let Ok((s, _)) = self.listener.accept() {
            s.set_nonblocking(false).ok();
            log::info!("button box connected");
            self.client = Some((BufReader::new(s.try_clone().expect("clone")), s));
        }
    }

    fn send(&mut self, v: &serde_json::Value) -> bool {
        let Some((_, w)) = &mut self.client else { return false };
        let ok = writeln!(w, "{v}").and_then(|_| w.flush()).is_ok();
        if !ok {
            self.client = None;
        }
        ok
    }

    fn show(&mut self, s: &Screen) {
        log::info!("SCREEN [{}]", s.title);
        for l in &s.lines {
            log::info!("SCREEN | {l}");
        }
        self.connect(false);
        if self.send(&serde_json::json!({ "show": s })) {
            // Wait for the box to draw it, so the screen is up before anything else happens.
            let mut line = String::new();
            let ok = match &mut self.client {
                Some((r, w)) => {
                    w.set_read_timeout(Some(std::time::Duration::from_secs(5))).ok();
                    let ok = r.read_line(&mut line).map(|n| n > 0).unwrap_or(false);
                    w.set_read_timeout(None).ok();
                    ok
                }
                None => false,
            };
            if !ok {
                self.client = None;
            }
        }
    }

    fn ask(&mut self, prompt: &str) -> UiResp {
        self.connect(true);
        if !self.send(&serde_json::json!({ "ask": prompt })) {
            return UiResp::Reject;
        }
        let mut line = String::new();
        let got = match &mut self.client {
            Some((r, _)) => r.read_line(&mut line).ok().filter(|n| *n > 0),
            None => None,
        };
        let resp = match (got, line.trim()) {
            (Some(_), "approve") => UiResp::Approve,
            (None, _) => {
                self.client = None;
                UiResp::Reject
            }
            _ => UiResp::Reject,
        };
        log::info!("BUTTON {prompt} -> {resp:?}");
        resp
    }
}

fn main() -> ! {
    log_server::init_wait().unwrap();
    log::set_max_level(log::LevelFilter::Info);
    let xns = xous_names::XousNames::new().unwrap();
    let sid = xns.register_name(UI_NAME, Some(1)).expect("can't register the UI");
    let addr = std::env::var("WITNESS_BUTTONS_ADDR").unwrap_or_else(|_| "127.0.0.1:7721".into());
    let mut b = Buttons { listener: TcpListener::bind(&addr).expect("can't bind the button box"), client: None };
    log::info!("ui up (PID {}): button box on tcp {addr}", xous::process::id());

    loop {
        let mut msg = xous::receive_message(sid).unwrap();
        if msg.body.id() != UI_OP_REQ {
            continue;
        }
        let Some(mem) = msg.body.memory_message_mut() else { continue };
        let buf: &mut [u8] = unsafe { mem.buf.as_slice_mut() };
        let resp = match ipc::get::<UiReq>(buf) {
            Ok(UiReq::Show(s)) => {
                b.show(&s);
                UiResp::Shown
            }
            Ok(UiReq::Ask(p)) => b.ask(&p),
            Err(e) => {
                log::warn!("bad UI request: {e:?}");
                UiResp::Reject
            }
        };
        ipc::put(buf, &resp).ok();
        drop(msg);
    }
}
