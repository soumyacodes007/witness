
#[allow(unused_imports)]
use crate::prelude::*;
use serde::{Deserialize, Serialize};
use core::fmt;

/// Why the device refused to sign. The code is machine-readable for the host and the
/// demo assertions; the detail is for humans.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RefusalCode {
    BadHeader,
    StaleHeader,
    BadProof,
    MissingState,
    CodeHashMismatch,
    UnknownDelegatecall,
    DelegateNotAllowlisted,
    AuthChainIdZero,
    SafeInvariantChanged,
    AccountCodeChanged,
    AccountNotProtected,
    StaleNonce,
    PolicyViolation,
    ExecutionFailed,
    Unsupported,
    Malformed,
    /// EIP-7851: the transaction would permanently disable the account's ECDSA key in
    /// favour of a key or code this device does not control.
    PermanentLockout,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Refusal {
    pub code: RefusalCode,
    pub detail: String,
}

impl Refusal {
    pub fn new(code: RefusalCode, detail: impl Into<String>) -> Self {
        Self { code, detail: detail.into() }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: {}", self.code, self.detail)
    }
}

impl core::error::Error for Refusal {}
