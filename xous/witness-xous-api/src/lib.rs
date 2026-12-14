//! The IPC contract between the Witness Xous processes.
//!
//! ```text
//!  host ──TCP/USB──▶ witness-usb ──▶ witness-verify ──▶ witness-signer ──▶ witness-ui
//!                    (untrusted)     (NO key: header,    (key + tip +       (screen and
//!                                     proofs, revm,       plan re-derivation, buttons)
//!                                     policy, bounds)     signing)                │
//!                                                              └──▶ one-way counter (keystore / emu)
//! ```
//!
//! Every server is registered with a connection limit of 1, so each one can only ever
//! be reached by the single process meant to call it.

pub const VERIFY_NAME: &str = "_Witness verify_";
pub const SIGNER_NAME: &str = "_Witness signer_";
pub const UI_NAME: &str = "_Witness UI_";
pub const OWC_NAME: &str = "_Witness one-way counter_";

/// witness-usb → witness-verify: mutable lend of [`FRAME_BUF_LEN`] bytes holding
/// `len: u32 LE ‖ frame bytes`; the reply frame overwrites it in the same layout.
pub const VERIFY_OP_FRAME: usize = 0;
/// witness-verify → witness-signer: mutable lend of [`SIGNER_BUF_LEN`] bytes holding
/// `len ‖ postcard(SignerReq)`; reply `len ‖ postcard(SignerResp)`.
pub const SIGNER_OP_REQ: usize = 0;
/// witness-signer → witness-ui: mutable lend of [`UI_BUF_LEN`] bytes holding
/// `len ‖ postcard(UiReq)`; reply `len ‖ postcard(UiResp)`.
pub const UI_OP_REQ: usize = 0;

/// One-way counter opcodes (blocking scalars). Reply `Scalar2(status, value)`.
pub mod owc_op {
    pub const READ: usize = 0;
    pub const INCREMENT: usize = 1;
}
pub const OWC_OK: usize = 0;
pub const OWC_ERR: usize = 1;

const PAGE: usize = 4096;
/// 512 KiB max frame + 4-byte length, in whole pages.
pub const FRAME_BUF_LEN: usize = (512usize * 1024 + 4).div_ceil(PAGE) * PAGE;
pub const SIGNER_BUF_LEN: usize = 64 * PAGE;
pub const UI_BUF_LEN: usize = 16 * PAGE;
