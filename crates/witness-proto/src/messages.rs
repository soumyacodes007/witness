//! Host ↔ device messages (over the USB link).

use alloy_primitives::Address;
use serde::{Deserialize, Serialize};
use witness_core::bundle::{Intent, ProofBundle};
use witness_core::device::SignOutcome;
use witness_core::lightclient::CommitteeUpdate;
use witness_core::refusal::Refusal;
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
    /// Move the L1 anchor to the next sync-committee period. The signer checks the
    /// update itself (2/3 of the current committee, finalized, next committee proven)
    /// and persists the new committee; no button press, like any light client.
    RotateL1 { update: Box<CommitteeUpdate> },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Response {
    Info { address: Address, tip: u64, cfg: Option<DeviceConfig> },
    Provisioned,
    Outcome(SignOutcome),
    Error(String),
    /// The new period, or why the device refused the update.
    Rotated(Result<u64, Refusal>),
}
