//! Witness device logic.
//!
//! The pipeline the device runs for every signing request:
//!
//! 1. [`header`]: authenticate the block header (L0: pinned header-oracle key) and
//!    check it is not older than the device's tip (anti-rollback, see [`tip`]).
//! 2. [`proofs`]: verify every account, storage slot and code blob in the bundle against
//!    the header's state root.
//! 3. [`analysis`]: simulate the transaction in revm on the proven state only
//!    ([`db::ProvenDb`] fails closed), extract [`effects`], run the [`policy`], derive
//!    the outcome-lock [`bounds`], build the wrapped transaction ([`wrap`]) and simulate
//!    that too.
//! 4. [`device`]: render the screen from the structured bounds, wait for the user, then
//!    sign the wrapped transaction.
//!
//! The host runs the same [`analysis`] code against an RPC-backed database to learn which
//! state to prove, so the two sides touch exactly the same accounts and slots.

#![cfg_attr(not(feature = "std"), no_std)]

#[macro_use]
extern crate alloc;

/// `alloc` types for modules that must build without `std`.
#[allow(unused_imports)]
pub(crate) mod prelude {
    pub use alloc::borrow::ToOwned;
    pub use alloc::boxed::Box;
    pub use alloc::string::{String, ToString};
    pub use alloc::vec::Vec;
}

pub mod abi;
pub mod analysis;
pub mod bounds;
pub mod bundle;
pub mod db;
pub mod device;
pub mod effects;
pub mod exec;
pub mod header;
pub mod lightclient;
pub mod policy;
pub mod proofs;
pub mod refusal;
pub mod screen;
#[cfg(feature = "std")]
pub mod tip;
pub mod wire;
pub mod wrap;

pub use alloy_primitives::{Address, B256, Bytes, I256, U256};
pub use refusal::{Refusal, RefusalCode};
