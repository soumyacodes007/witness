//! The Witness verify process. Holds no key and never touches the screen.
//!
//! Decodes the untrusted frame lent by `witness-usb`, then for a `Sign` request:
//! authenticates the header against the pinned oracle, checks it against the device
//! tip, verifies every proof against the state root, simulates the intent in revm on
//! the proven state only, extracts effects, runs the policy, derives the outcome lock
//! and builds + simulates the wrapped transaction. It sends the result (or the reason it
//! refused) to `witness-signer`, which renders the screen and asks the user.
//!
//! On a Dabao this is the process that would get the big stack and the EVM; a parsing
//! bug here can at worst make the signer show a refusal, or show effects that the
//! signer then re-binds to exactly what it signs.

use std::time::Instant;

use witness_core::bundle::Intent;
use witness_core::device::verify_and_analyze;
use witness_core::wire::VerifiedWire;
use witness_proto::ipc::{self, SignerReq, SignerResp};
use witness_proto::{Envelope, PROTOCOL_VERSION, Request, Response, decode_frame, encode_frame};
use witness_xous_api::{FRAME_BUF_LEN, SIGNER_BUF_LEN, SIGNER_NAME, SIGNER_OP_REQ, VERIFY_NAME, VERIFY_OP_FRAME};

struct SignerLink {
    cid: xous::CID,
    page: xous::MemoryRange,
}

impl SignerLink {
    fn call(&mut self, req: &SignerReq) -> Result<SignerResp, String> {
        {
            let buf: &mut [u8] = unsafe { self.page.as_slice_mut() };
            ipc::put(buf, req).map_err(|e| format!("request too large for the signer buffer: {e:?}"))?;
        }
        xous::send_message(self.cid, xous::Message::new_lend_mut(SIGNER_OP_REQ, self.page, None, None))
            .map_err(|e| format!("signer unreachable: {e:?}"))?;
        let buf: &[u8] = unsafe { self.page.as_slice() };
        ipc::get(buf).map_err(|e| format!("bad signer reply: {e:?}"))
    }
}

fn intent_kind(i: &Intent) -> &'static str {
    match i {
        Intent::Account { .. } => "account tx",
        Intent::Delegate7702 { .. } => "EIP-7702 delegation",
        Intent::SafeTx { .. } => "Safe tx",
    }
}

fn to_response(r: SignerResp) -> Response {
    match r {
        SignerResp::Info { address, tip, cfg } => Response::Info { address, tip, cfg },
        SignerResp::Provisioned => Response::Provisioned,
        SignerResp::Outcome(o) => Response::Outcome(o),
        SignerResp::Error(e) => Response::Error(e),
        SignerResp::Rotated(r) => Response::Rotated(r),
    }
}

fn handle(signer: &mut SignerLink, req: Request) -> Response {
    let r = match req {
        Request::Hello => signer.call(&SignerReq::Info),
        Request::Provision { cfg } => signer.call(&SignerReq::Provision(cfg)),
        // Not checked here: the signer checks it, so this process cannot install a committee.
        Request::RotateL1 { update } => signer.call(&SignerReq::RotateL1(update)),
        Request::Sign { bundle, intent } => {
            let (address, tip, cfg) = match signer.call(&SignerReq::Info) {
                Ok(SignerResp::Info { address, tip, cfg: Some(cfg) }) => (address, tip, cfg),
                Ok(SignerResp::Info { cfg: None, .. }) => return Response::Error("device not provisioned".into()),
                Ok(other) => return Response::Error(format!("unexpected signer reply {other:?}")),
                Err(e) => return Response::Error(e),
            };
            let t = Instant::now();
            let verified = verify_and_analyze(&cfg, address, tip, &bundle, &intent);
            match &verified {
                Ok(v) => log::info!(
                    "verified {} at block {}: {} accounts proven, {} findings, in {} ms",
                    intent_kind(&intent),
                    v.head_number,
                    bundle.accounts.len(),
                    v.analysis.findings.len(),
                    t.elapsed().as_millis()
                ),
                Err(r) => log::info!("REFUSED {}: {r}", intent_kind(&intent)),
            }
            let verified = verified.map(|v| Box::new(VerifiedWire::from_verified(&v)));
            signer.call(&SignerReq::Decide { verified, intent })
        }
    };
    match r {
        Ok(r) => to_response(r),
        Err(e) => Response::Error(e),
    }
}

fn main() -> ! {
    log_server::init_wait().unwrap();
    log::set_max_level(log::LevelFilter::Info);
    let xns = xous_names::XousNames::new().unwrap();
    // Connect to the signer before registering: its server admits one connection.
    let cid = xns.request_connection_blocking(SIGNER_NAME).expect("no signer");
    let page = xous::map_memory(None, None, SIGNER_BUF_LEN, xous::MemoryFlags::R | xous::MemoryFlags::W)
        .expect("can't allocate the signer buffer");
    let mut signer = SignerLink { cid, page };
    let sid = xns.register_name(VERIFY_NAME, Some(1)).expect("can't register verify");
    log::info!("verify up (PID {}): no key in this process", xous::process::id());

    loop {
        let mut msg = xous::receive_message(sid).unwrap();
        if msg.body.id() != VERIFY_OP_FRAME {
            log::warn!("unknown verify opcode {}", msg.body.id());
            continue;
        }
        let Some(mem) = msg.body.memory_message_mut() else {
            log::warn!("verify opcode must be a mutable lend");
            continue;
        };
        let buf: &mut [u8] = unsafe { mem.buf.as_slice_mut() };
        let len = u32::from_le_bytes(buf[..4].try_into().unwrap()) as usize;
        let (id, resp) = if len > FRAME_BUF_LEN - 4 {
            (0, Response::Error("frame length out of range".into()))
        } else {
            match decode_frame::<Request>(&buf[4..4 + len]) {
                Ok(env) => (env.id, handle(&mut signer, env.body)),
                Err(e) => {
                    log::warn!("bad frame from host: {e}");
                    (0, Response::Error(format!("bad frame: {e}")))
                }
            }
        };
        let mut reply = encode_frame(&Envelope { version: PROTOCOL_VERSION, id, body: resp });
        if reply.len() > FRAME_BUF_LEN - 4 {
            reply = encode_frame(&Envelope::new(id, Response::Error("reply too large".into())));
        }
        buf[..4].copy_from_slice(&(reply.len() as u32).to_le_bytes());
        buf[4..4 + reply.len()].copy_from_slice(&reply);
        drop(msg);
    }
}
