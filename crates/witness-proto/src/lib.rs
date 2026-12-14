//! Witness wire protocol.
//!
//! ```text
//!  host ──USB/TCP frames──▶ witness-usb ──IPC──▶ witness-verify ──IPC──▶ witness-signer ──IPC──▶ witness-ui
//!                           (untrusted,          (no key: header,        (key, tip, plan         (screen +
//!                            dumb pipe)           proofs, revm)           re-derivation)          buttons)
//! ```
//!
//! [`frame`] is the byte-stream framing. [`Request`] / [`Response`] cross the USB link.
//! [`ipc`] holds the messages the device processes lend each other.

pub mod frame;
#[cfg(feature = "messages")]
pub mod ipc;
#[cfg(feature = "messages")]
mod messages;

pub use frame::{Envelope, FrameError, FrameReader, MAX_FRAME, decode_frame, encode_frame, write_frame};
#[cfg(feature = "messages")]
pub use messages::{Request, Response};

/// Bumped on any change to a message layout.
/// v2: adds `RotateL1` (sync-committee rotation).
pub const PROTOCOL_VERSION: u16 = 2;
