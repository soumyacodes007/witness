//! Host ↔ device messages (over the USB link).

use alloy_primitives::Address;
use serde::{Deserialize, Serialize};
use witness_core::bundle::{Intent, ProofBundle};
use witness_core::device::SignOutcome;
use witness_core::policy::DeviceConfig;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Request {
    /// Who are you, what block have you seen, how are you configured.
    Hello,
    /// First-boot configuration: chain id, pinned header oracle, allowlist. Shown on
    /// the screen and confirmed with a button; refused once already provisioned.
    Provision { cfg: DeviceConfig },
    /// Verify the bundle, simulate the intent, show the result, and sign the wrapped
    /// transaction if the user approves.
    Sign { bundle: ProofBundle, intent: Intent },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Response {
    Info { address: Address, tip: u64, cfg: Option<DeviceConfig> },
    Provisioned,
    Outcome(SignOutcome),
    Error(String),
}
