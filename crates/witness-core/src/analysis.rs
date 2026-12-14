//! The verify side of the device, shared with the host: simulate the intent, extract
//! effects, apply policy, derive the lock, build and simulate the wrapped transaction.
//! Everything here reads state only through a [`StateSource`].

#[allow(unused_imports)]
use crate::prelude::*;

use crate::abi::{self, Bounds, Call, SafeTx};
use crate::bounds;
use crate::bundle::{Fees, Intent, SafeTxFields};
use crate::db::{DbError, Overrides, StateSource, mapping_slot_addr, mapping_slot_b256, slot_u64};
use crate::effects::{self, CodeChange, Effects};
use crate::exec::{SimEnv, SimError, SimTx, simulate};
use crate::policy::{self, DeviceConfig, Finding};
use crate::refusal::{Refusal, RefusalCode};
use crate::wrap;
use alloy_primitives::{Address, B256, Bytes, U256, keccak256};

/// What the signer will sign, derived deterministically from (intent, bounds, gas).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Plan {
    Account { nonce: u64, gas: u64, fees: Fees, calldata: Bytes },
    Safe { safe: Address, safe_tx: SafeTx, hash: B256 },
    Delegate { nonce: u64, auth_chain_id: u64, delegate: Address, fees: Fees },
}

#[derive(Clone, Debug)]
pub struct Analysis {
    pub subject: Address,
    pub is_safe: bool,
    pub effects: Effects,
    pub findings: Vec<Finding>,
    pub bounds: Option<Bounds>,
    /// Gas used by the wrapped simulation (input to the plan).
    pub wrapped_gas: u64,
    pub plan: Option<Plan>,
    pub env: SimEnv,
    /// How the header was authenticated (set by the device after analysis).
    pub anchor: String,
}

impl Analysis {
    pub fn refusal(&self) -> Option<Refusal> {
        policy::first_refusal(&self.findings).map(|(c, t)| Refusal::new(c, t))
    }
}

fn db_refusal(e: DbError) -> Refusal {
    match e {
        DbError::Missing(m) => Refusal::new(RefusalCode::MissingState, m.to_string()),
        DbError::Backend(b) => Refusal::new(RefusalCode::Malformed, b),
    }
}

fn sim_refusal(e: SimError) -> Refusal {
    match e {
        SimError::Db(d) => db_refusal(d),
        SimError::Invalid(s) => Refusal::new(RefusalCode::ExecutionFailed, format!("invalid transaction: {s}")),
    }
}

pub fn delegation_designator(delegate: Address) -> Bytes {
    let mut v = vec![0xef, 0x01, 0x00];
    v.extend_from_slice(delegate.as_slice());
    v.into()
}

/// Build the plan from (intent, bounds, gas). Used by both sides of the device.
pub fn plan_for(cfg: &DeviceConfig, intent: &Intent, b: &Bounds, wrapped_gas: u64) -> Result<Plan, Refusal> {
    Ok(match intent {
        Intent::Account { nonce, to, value, data, fees } => Plan::Account {
            nonce: *nonce,
            gas: wrap::gas_with_margin(wrapped_gas),
            fees: fees.clone(),
            calldata: wrap::execute_calldata(vec![Call { to: *to, value: *value, data: data.clone() }], b),
        },
        Intent::SafeTx { safe, tx, .. } => {
            let orig = to_safe_tx(tx);
            let w = wrap::safe_wrapped(cfg.allow.multisend, cfg.allow.witness_assert, &orig, b);
            let hash = wrap::safe_tx_hash(cfg.chain_id, *safe, &w);
            Plan::Safe { safe: *safe, safe_tx: w, hash }
        }
        Intent::Delegate7702 { .. } => {
            return Err(Refusal::new(RefusalCode::Malformed, "delegation has no bounds"));
        }
    })
}

pub fn to_safe_tx(t: &SafeTxFields) -> SafeTx {
    wrap::safe_tx(t.to, t.value, t.data.clone(), t.operation, t.nonce)
}

pub fn from_safe_tx(t: &SafeTx) -> SafeTxFields {
    SafeTxFields { to: t.to, value: t.value, data: t.data.clone(), operation: t.operation, nonce: t.nonce }
}

pub fn analyze<S: StateSource>(
    cfg: &DeviceConfig,
    device: Address,
    env: &SimEnv,
    intent: &Intent,
    src: &S,
) -> Result<Analysis, Refusal> {
    match intent {
        Intent::Account { nonce, to, value, data, .. } => analyze_account(cfg, device, env, intent, *nonce, *to, *value, data, src),
        Intent::SafeTx { safe, tx, cosigners } => analyze_safe(cfg, device, env, intent, *safe, tx, cosigners, src),
        Intent::Delegate7702 { nonce, auth_chain_id, delegate, fees } => {
            analyze_delegation(cfg, device, env, *nonce, *auth_chain_id, *delegate, fees, src)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn analyze_account<S: StateSource>(
    cfg: &DeviceConfig,
    device: Address,
    env: &SimEnv,
    intent: &Intent,
    nonce: u64,
    to: Address,
    value: U256,
    data: &Bytes,
    src: &S,
) -> Result<Analysis, Refusal> {
    let acct = src.account(device).map_err(db_refusal)?;
    if acct.nonce != nonce {
        return Err(Refusal::new(
            RefusalCode::StaleNonce,
            format!("intent nonce {nonce} but your account's proven nonce is {}", acct.nonce),
        ));
    }
    let code = src.code(device).map_err(db_refusal)?;
    if code != delegation_designator(cfg.allow.witness_account) {
        return Err(Refusal::new(
            RefusalCode::AccountNotProtected,
            "your account is not delegated to the allowlisted WitnessAccount",
        ));
    }
    let wa = src.account(cfg.allow.witness_account).map_err(db_refusal)?;
    if wa.code_hash != cfg.allow.witness_account_codehash {
        return Err(Refusal::new(RefusalCode::CodeHashMismatch, "WitnessAccount code hash is not the allowlisted one"));
    }

    let ov = Overrides::default();
    let sim = simulate(src.db(&ov), env, &SimTx { caller: device, to, value, data: data.clone(), nonce: Some(nonce) })
        .map_err(sim_refusal)?;
    let fx = effects::extract(&sim, src).map_err(db_refusal)?;
    let findings = policy::evaluate(cfg, &fx, device, false);
    let mut a = Analysis {
        anchor: String::new(),
        subject: device,
        is_safe: false,
        effects: fx,
        findings,
        bounds: None,
        wrapped_gas: 0,
        plan: None,
        env: env.clone(),
    };
    if a.refusal().is_some() {
        return Ok(a);
    }
    let b = bounds::derive(cfg, &a.effects, device, false, env.timestamp);
    let calldata = wrap::execute_calldata(vec![Call { to, value, data: data.clone() }], &b);
    let wsim = simulate(src.db(&ov), env, &SimTx { caller: device, to: device, value: U256::ZERO, data: calldata, nonce: Some(nonce) })
        .map_err(sim_refusal)?;
    if !wsim.success {
        return Err(Refusal::new(
            RefusalCode::ExecutionFailed,
            format!("the locked transaction would revert: {}", effects::decode_revert(&wsim.output)),
        ));
    }
    a.wrapped_gas = wsim.gas_used;
    a.plan = Some(plan_for(cfg, intent, &b, wsim.gas_used)?);
    a.bounds = Some(b);
    Ok(a)
}

#[allow(clippy::too_many_arguments)]
fn analyze_safe<S: StateSource>(
    cfg: &DeviceConfig,
    device: Address,
    env: &SimEnv,
    intent: &Intent,
    safe: Address,
    tx: &SafeTxFields,
    cosigners: &[Address],
    src: &S,
) -> Result<Analysis, Refusal> {
    let dr = db_refusal;
    let singleton = Address::from_word(B256::from(src.storage(safe, B256::ZERO).map_err(dr)?));
    let sing = src.account(singleton).map_err(dr)?;
    if sing.code_hash != cfg.allow.safe_singleton_codehash {
        return Err(Refusal::new(RefusalCode::Unsupported, format!("{safe} does not run the allowlisted Safe singleton")));
    }
    let safe_nonce = src.storage(safe, slot_u64(abi::SAFE_NONCE_SLOT)).map_err(dr)?;
    if safe_nonce != tx.nonce {
        return Err(Refusal::new(
            RefusalCode::StaleNonce,
            format!("Safe tx nonce {} but the Safe's proven nonce is {safe_nonce}", tx.nonce),
        ));
    }
    let threshold = src.storage(safe, slot_u64(4)).map_err(dr)?;
    let owners_base = slot_u64(2);
    let is_owner = |a: Address| -> Result<bool, Refusal> {
        Ok(!src.storage(safe, mapping_slot_addr(a, owners_base)).map_err(dr)?.is_zero())
    };
    if !is_owner(device)? {
        return Err(Refusal::new(RefusalCode::Unsupported, "this device is not an owner of the Safe"));
    }
    let need = threshold.saturating_to::<usize>();
    let mut signers = vec![device];
    for c in cosigners {
        if signers.len() >= need {
            break;
        }
        if *c == device || !is_owner(*c)? {
            return Err(Refusal::new(RefusalCode::Unsupported, format!("cosigner {c} is not an owner")));
        }
        signers.push(*c);
    }
    if signers.len() < need {
        return Err(Refusal::new(RefusalCode::Unsupported, format!("threshold {need} needs more cosigners")));
    }

    let run = |stx: &SafeTx| {
        let hash = wrap::safe_tx_hash(cfg.chain_id, safe, stx);
        let mut ov = Overrides::default();
        for s in signers.iter().filter(|s| **s != device) {
            let inner = mapping_slot_addr(*s, slot_u64(abi::SAFE_APPROVED_HASHES_SLOT));
            ov.storage.insert((safe, mapping_slot_b256(hash, inner)), U256::from(1));
        }
        let data = wrap::exec_transaction_calldata(stx, wrap::approved_hash_signatures(&signers));
        simulate(src.db(&ov), env, &SimTx { caller: device, to: safe, value: U256::ZERO, data, nonce: None })
            .map_err(sim_refusal)
    };

    let orig = to_safe_tx(tx);
    let sim = run(&orig)?;
    let fx = effects::extract(&sim, src).map_err(dr)?;
    let mut findings = policy::evaluate(cfg, &fx, safe, true);
    if tx.operation == 1 && !findings.iter().any(|f| f.level == policy::Level::Refuse(RefusalCode::UnknownDelegatecall)) {
        let allowed = tx.to == cfg.allow.multisend;
        if !allowed {
            findings.push(Finding::refuse(
                RefusalCode::UnknownDelegatecall,
                format!("Safe operation DELEGATECALL into unknown code {}", tx.to),
            ));
        }
    }
    let others: Vec<String> = signers.iter().filter(|s| **s != device).map(policy::short).collect();
    if !others.is_empty() {
        findings.push(Finding::info(format!("simulation assumes {} also sign this exact hash", others.join(", "))));
    }
    let mut a = Analysis {
        anchor: String::new(),
        subject: safe,
        is_safe: true,
        effects: fx,
        findings,
        bounds: None,
        wrapped_gas: 0,
        plan: None,
        env: env.clone(),
    };
    if a.refusal().is_some() {
        return Ok(a);
    }
    if tx.operation != 0 {
        return Err(Refusal::new(RefusalCode::Unsupported, "v1 locks only CALL Safe transactions"));
    }
    let b = bounds::derive(cfg, &a.effects, safe, true, env.timestamp);
    let w = wrap::safe_wrapped(cfg.allow.multisend, cfg.allow.witness_assert, &orig, &b);
    let wsim = run(&w)?;
    if !wsim.success {
        return Err(Refusal::new(
            RefusalCode::ExecutionFailed,
            format!("the locked Safe transaction would revert: {}", effects::decode_revert(&wsim.output)),
        ));
    }
    a.wrapped_gas = wsim.gas_used;
    a.plan = Some(plan_for(cfg, intent, &b, wsim.gas_used)?);
    a.bounds = Some(b);
    Ok(a)
}

#[allow(clippy::too_many_arguments)]
fn analyze_delegation<S: StateSource>(
    cfg: &DeviceConfig,
    device: Address,
    env: &SimEnv,
    nonce: u64,
    auth_chain_id: u64,
    delegate: Address,
    fees: &Fees,
    src: &S,
) -> Result<Analysis, Refusal> {
    let acct = src.account(device).map_err(db_refusal)?;
    if acct.nonce != nonce {
        return Err(Refusal::new(
            RefusalCode::StaleNonce,
            format!("intent nonce {nonce} but your account's proven nonce is {}", acct.nonce),
        ));
    }
    let d = src.account(delegate).map_err(db_refusal)?;
    let after = keccak256(delegation_designator(delegate));
    let fx = Effects {
        success: true,
        code_changes: vec![CodeChange { account: device, before: acct.code_hash, after }],
        ..Default::default()
    };
    let mut findings = Vec::new();
    let hegota = "under Hegota/EIP-7851 (draft) a delegation like this could become PERMANENT";
    if auth_chain_id == 0 {
        findings.push(Finding::refuse(
            RefusalCode::AuthChainIdZero,
            format!("delegation valid on EVERY chain (chain_id 0); {hegota}"),
        ));
    } else if auth_chain_id != cfg.chain_id {
        findings.push(Finding::refuse(RefusalCode::PolicyViolation, format!("delegation for chain {auth_chain_id}")));
    }
    if !(delegate == cfg.allow.witness_account && d.exists && d.code_hash == cfg.allow.witness_account_codehash) {
        findings.push(Finding::refuse(
            RefusalCode::DelegateNotAllowlisted,
            format!("hands your account to unknown code {delegate} (code {}); {hegota}", d.code_hash),
        ));
    }
    let plan = policy::first_refusal(&findings)
        .is_none()
        .then(|| Plan::Delegate { nonce, auth_chain_id, delegate, fees: fees.clone() });
    Ok(Analysis {
        anchor: String::new(),
        subject: device,
        is_safe: false,
        effects: fx,
        findings,
        bounds: None,
        wrapped_gas: 0,
        plan,
        env: env.clone(),
    })
}
