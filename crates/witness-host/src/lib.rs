//! Witness host side (untrusted by the device).
//!
//! * [`rpc`]: minimal JSON-RPC client.
//! * [`recorder`]: a [`witness_core::db::StateSource`] that fetches state over RPC with
//!   `eth_getProof` and records every proof, so running the device's own analysis on the
//!   host yields exactly the bundle the device needs.
//! * [`oracle`]: the L0 header oracle (separate key, reads the node directly).
//! * [`chain`]: devnet helpers (deploy, send, receipts) for the demo.
//! * [`device`]: the device over a frame link (Xous hosted mode) or in-process.
//! * [`tamper`]: what a hostile host does to a bundle (for the attack demos).

pub mod beacon;
pub mod chain;
pub mod device;
pub mod diff;
pub mod oracle;
pub mod recorder;
pub mod rpc;
pub mod tamper;
