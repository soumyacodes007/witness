//! Messages between the device's own processes, carried in lent IPC buffers as
//! `len: u32 LE ‖ postcard bytes` (the reply overwrites the request in place).

use alloy_primitives::Address;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use witness_core::bundle::Intent;
use witness_core::device::SignOutcome;
use witness_core::lightclient::CommitteeUpdate;
use witness_core::policy::DeviceConfig;
use witness_core::refusal::Refusal;
use witness_core::screen::Screen;
use witness_core::wire::VerifiedWire;

/// witness-verify → witness-signer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignerReq {
    Info,
    Provision(DeviceConfig),
    /// The verify process's result for one request: either the analysis or why it
    /// refused. The signer shows either one on the screen.
    Decide { verified: Result<Box<VerifiedWire>, Refusal>, intent: Intent },
    /// Forwarded as received: the signer verifies it, not the verify process, so a
    /// compromised verify process cannot install a committee.
    RotateL1(Box<CommitteeUpdate>),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignerResp {
    Info { address: Address, tip: u64, cfg: Option<DeviceConfig> },
    Provisioned,
    Outcome(SignOutcome),
    Error(String),
    Rotated(Result<u64, Refusal>),
}

/// witness-signer → witness-ui.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum UiReq {
    Show(Screen),
    /// Block until a button press. Reply: [`UiResp`].
    Ask(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum UiResp {
    Shown,
    Approve,
    Reject,
}

#[derive(Debug, PartialEq, Eq)]
pub enum BufError {
    TooLarge,
    Length,
    Decode(String),
}

/// Write `len ‖ postcard(v)` into an IPC buffer.
pub fn put<T: Serialize>(buf: &mut [u8], v: &T) -> Result<(), BufError> {
    let bytes = postcard::to_stdvec(v).map_err(|e| BufError::Decode(e.to_string()))?;
    if bytes.len() + 4 > buf.len() {
        return Err(BufError::TooLarge);
    }
    buf[..4].copy_from_slice(&(bytes.len() as u32).to_le_bytes());
    buf[4..4 + bytes.len()].copy_from_slice(&bytes);
    Ok(())
}

/// Read `len ‖ postcard(v)` from an IPC buffer, bounds-checked.
pub fn get<T: DeserializeOwned>(buf: &[u8]) -> Result<T, BufError> {
    if buf.len() < 4 {
        return Err(BufError::Length);
    }
    let len = u32::from_le_bytes(buf[..4].try_into().unwrap()) as usize;
    if len > buf.len() - 4 {
        return Err(BufError::Length);
    }
    postcard::from_bytes(&buf[4..4 + len]).map_err(|e| BufError::Decode(e.to_string()))
}
