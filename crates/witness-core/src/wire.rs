//! The verify → signer hand-off inside the device, as plain serde data.
//!
//! In Xous hosted mode (and on the Dabao) `witness-verify` and `witness-signer` are
//! separate processes. The verify process holds no key; it sends the signer a
//! [`VerifiedWire`]. The signer does not take the verify process's word for what to
//! sign: [`crate::device::Signer::decide`] re-derives the plan from (intent, bounds,
//! gas) and refuses if the two disagree, and renders the screen itself from the
//! structured effects and bounds.

#[allow(unused_imports)]
use crate::prelude::*;

use crate::abi::{Bounds, SafeTx};
use crate::analysis::{Analysis, Plan};
use crate::bundle::Fees;
use crate::device::Verified;
use crate::effects::Effects;
use crate::exec::SimEnv;
use crate::policy::Finding;
use crate::refusal::{Refusal, RefusalCode};
use alloy_primitives::{Address, B256, Bytes};
use alloy_sol_types::SolValue;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PlanWire {
    Account { nonce: u64, gas: u64, fees: Fees, calldata: Bytes },
    /// `safe_tx` is the ABI encoding of the `SafeTx` struct.
    Safe { safe: Address, safe_tx: Bytes, hash: B256 },
    Delegate { nonce: u64, auth_chain_id: u64, delegate: Address, fees: Fees },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedWire {
    pub subject: Address,
    pub is_safe: bool,
    pub effects: Effects,
    pub findings: Vec<Finding>,
    /// ABI encoding of the `Bounds` struct (exactly what goes on chain).
    pub bounds: Option<Bytes>,
    pub wrapped_gas: u64,
    pub plan: Option<PlanWire>,
    pub env: SimEnv,
    pub head_number: u64,
    pub anchor: String,
}

fn bad(what: &str) -> Refusal {
    Refusal::new(RefusalCode::Malformed, format!("verify hand-off: bad {what}"))
}

impl PlanWire {
    pub fn from_plan(p: &Plan) -> Self {
        match p {
            Plan::Account { nonce, gas, fees, calldata } => {
                PlanWire::Account { nonce: *nonce, gas: *gas, fees: fees.clone(), calldata: calldata.clone() }
            }
            Plan::Safe { safe, safe_tx, hash } => {
                PlanWire::Safe { safe: *safe, safe_tx: safe_tx.abi_encode().into(), hash: *hash }
            }
            Plan::Delegate { nonce, auth_chain_id, delegate, fees } => PlanWire::Delegate {
                nonce: *nonce,
                auth_chain_id: *auth_chain_id,
                delegate: *delegate,
                fees: fees.clone(),
            },
        }
    }

    pub fn to_plan(&self) -> Result<Plan, Refusal> {
        Ok(match self {
            PlanWire::Account { nonce, gas, fees, calldata } => {
                Plan::Account { nonce: *nonce, gas: *gas, fees: fees.clone(), calldata: calldata.clone() }
            }
            PlanWire::Safe { safe, safe_tx, hash } => Plan::Safe {
                safe: *safe,
                safe_tx: SafeTx::abi_decode(safe_tx).map_err(|_| bad("safe tx"))?,
                hash: *hash,
            },
            PlanWire::Delegate { nonce, auth_chain_id, delegate, fees } => Plan::Delegate {
                nonce: *nonce,
                auth_chain_id: *auth_chain_id,
                delegate: *delegate,
                fees: fees.clone(),
            },
        })
    }
}

impl VerifiedWire {
    pub fn from_verified(v: &Verified) -> Self {
        let a = &v.analysis;
        VerifiedWire {
            subject: a.subject,
            is_safe: a.is_safe,
            effects: a.effects.clone(),
            findings: a.findings.clone(),
            bounds: a.bounds.as_ref().map(|b| b.abi_encode().into()),
            wrapped_gas: a.wrapped_gas,
            plan: a.plan.as_ref().map(PlanWire::from_plan),
            env: a.env.clone(),
            head_number: v.head_number,
            anchor: a.anchor.clone(),
        }
    }

    pub fn into_verified(self) -> Result<Verified, Refusal> {
        let bounds = match &self.bounds {
            Some(b) => Some(Bounds::abi_decode(b).map_err(|_| bad("bounds"))?),
            None => None,
        };
        let plan = match &self.plan {
            Some(p) => Some(p.to_plan()?),
            None => None,
        };
        Ok(Verified {
            analysis: Analysis {
                subject: self.subject,
                is_safe: self.is_safe,
                effects: self.effects,
                findings: self.findings,
                bounds,
                wrapped_gas: self.wrapped_gas,
                plan,
                env: self.env,
                anchor: self.anchor,
            },
            head_number: self.head_number,
        })
    }
}
