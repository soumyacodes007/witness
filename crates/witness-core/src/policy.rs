//! Rules the signer applies to the effects. Refusals end the request; warnings need a
//! second confirmation on the device.

#[allow(unused_imports)]
use crate::prelude::*;

use crate::abi::{EIP1967_ADMIN_SLOT, EIP1967_IMPL_SLOT, SAFE_FALLBACK_SLOT, SAFE_GUARD_SLOT, SAFE_NONCE_SLOT};
use crate::db::slot_u64;
use crate::effects::Effects;
use crate::refusal::RefusalCode;
use alloy_primitives::{Address, B256, U256};
use serde::{Deserialize, Serialize};

/// Contracts the device trusts, pinned by address and runtime code hash. Set up once and
/// approved on the device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Allowlist {
    pub witness_account: Address,
    pub witness_account_codehash: B256,
    pub witness_assert: Address,
    pub multisend: Address,
    pub multisend_codehash: B256,
    pub safe_singleton_codehash: B256,
}

/// Hegota (EIP-7851 + EIP-8141, drafts): the post-quantum account this user may migrate
/// to. Migrating disables the account's ECDSA key forever, so the device allows it only
/// into the pinned PQ account code, keyed by the user's own leanSig public key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hegota {
    /// keccak256 of the user's leanSig public key (the EIP-8141 LEANSPHINCS key id).
    pub pq_key: B256,
    pub pq_account: Address,
    pub pq_account_codehash: B256,
    /// Raw helper that runs `SETSELFDELEGATE` when DELEGATECALLed by WitnessAccount.
    pub migrator: Address,
    pub migrator_codehash: B256,
}

/// Where a migrated account keeps its PQ key id: `keccak256("witness.pq.key")`.
pub fn pq_key_slot() -> B256 {
    alloy_primitives::keccak256("witness.pq.key")
}

/// The EVM rules the chain runs. The device simulates with exactly these.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum EvmSpec {
    #[default]
    Prague,
    /// Fusaka's execution layer: adds the EIP-7825 per-transaction gas cap (2^24).
    Osaka,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceConfig {
    pub chain_id: u64,
    /// L0 header oracle (pinned).
    pub oracle: Address,
    pub allow: Allowlist,
    /// Extra outflow tolerated in the lock, in basis points (0 = exact).
    pub slippage_bps: u32,
    /// Lock deadline after the simulated block timestamp, seconds.
    pub deadline_secs: u64,
    /// L1 header anchor (sync committee). When set, oracle signatures are not accepted.
    #[serde(default)]
    pub l1: Option<crate::lightclient::L1Anchor>,
    /// Set when the chain runs Hegota (EIP-7851 `SETSELFDELEGATE`).
    #[serde(default)]
    pub hegota: Option<Hegota>,
    /// EVM fork of the chain (Prague unless provisioned otherwise).
    #[serde(default)]
    pub spec: EvmSpec,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Level {
    Refuse(RefusalCode),
    Warn,
    Info,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub level: Level,
    pub text: String,
}

impl Finding {
    pub fn refuse(code: RefusalCode, text: impl Into<String>) -> Self {
        Finding { level: Level::Refuse(code), text: text.into() }
    }
    pub fn warn(text: impl Into<String>) -> Self {
        Finding { level: Level::Warn, text: text.into() }
    }
    pub fn info(text: impl Into<String>) -> Self {
        Finding { level: Level::Info, text: text.into() }
    }
}

pub fn first_refusal(f: &[Finding]) -> Option<(RefusalCode, String)> {
    f.iter().find_map(|x| match x.level {
        Level::Refuse(c) => Some((c, x.text.clone())),
        _ => None,
    })
}

pub fn has_warnings(f: &[Finding]) -> bool {
    f.iter().any(|x| x.level == Level::Warn)
}

pub fn short(a: &Address) -> String {
    let s = a.to_string();
    format!("{}…{}", &s[..6], &s[s.len() - 4..])
}

pub fn short_b256(h: &B256) -> String {
    let s = h.to_string();
    format!("{}…{}", &s[..10], &s[s.len() - 4..])
}

fn safe_slot_name(slot: B256) -> String {
    if slot == B256::ZERO {
        "IMPLEMENTATION (singleton, slot 0)".into()
    } else if slot == slot_u64(3) {
        "owner count".into()
    } else if slot == slot_u64(4) {
        "threshold".into()
    } else if slot == SAFE_GUARD_SLOT {
        "guard".into()
    } else if slot == SAFE_FALLBACK_SLOT {
        "fallback handler".into()
    } else {
        format!("storage slot {slot}")
    }
}

/// Which code may run in the subject's own context.
fn delegate_allowed(cfg: &DeviceConfig, code: Address, code_hash: B256, is_safe: bool) -> bool {
    if is_safe && code_hash == cfg.allow.safe_singleton_codehash {
        return true; // the Safe proxy running its own singleton
    }
    if code == cfg.allow.multisend && code_hash == cfg.allow.multisend_codehash {
        return true;
    }
    if let Some(h) = &cfg.hegota
        && !is_safe
        && code == h.migrator
        && code_hash == h.migrator_codehash
    {
        return true;
    }
    false
}

/// Evaluate effects of the *unwrapped* intent for `subject` (the device's account or Safe).
pub fn evaluate(cfg: &DeviceConfig, fx: &Effects, subject: Address, is_safe: bool) -> Vec<Finding> {
    let mut out = Vec::new();

    if !fx.success {
        out.push(Finding::refuse(
            RefusalCode::ExecutionFailed,
            format!("transaction fails: {}", fx.revert.clone().unwrap_or_default()),
        ));
    }

    for d in &fx.delegatecalls {
        if d.context == subject && !delegate_allowed(cfg, d.code, d.code_hash, is_safe) {
            out.push(Finding::refuse(
                RefusalCode::UnknownDelegatecall,
                format!("DELEGATECALL from your {} into unknown code {}", if is_safe { "Safe" } else { "account" }, d.code),
            ));
        }
    }

    // EIP-7851: a self-delegation disables the ECDSA key FOREVER. Allowed only into the
    // pinned PQ account, keyed by the user's own leanSig key.
    let mut pq_ok = false;
    for d in &fx.delegation_changes {
        if d.account != subject {
            continue;
        }
        let forever = "PERMANENT: your ECDSA key is disabled forever (EIP-7851), nothing can undo it";
        match &cfg.hegota {
            Some(h) if d.delegate == h.pq_account && d.delegate_code_hash == h.pq_account_codehash => {
                if d.pq_key == h.pq_key {
                    pq_ok = true;
                    out.push(Finding::warn(format!(
                        "{forever}. Your account moves to the post-quantum account {}, controlled by YOUR leanSig key {}",
                        short(&d.delegate),
                        short_b256(&d.pq_key)
                    )));
                } else {
                    out.push(Finding::refuse(
                        RefusalCode::PermanentLockout,
                        format!(
                            "{forever}. Control passes to PQ key {}, which is NOT your key {}",
                            short_b256(&d.pq_key),
                            short_b256(&h.pq_key)
                        ),
                    ));
                }
            }
            _ => out.push(Finding::refuse(
                RefusalCode::PermanentLockout,
                format!("{forever}. Your account is handed to unknown code {} (code {})", d.delegate, short_b256(&d.delegate_code_hash)),
            )),
        }
    }

    for w in &fx.storage_writes {
        if pq_ok && w.account == subject && w.slot == pq_key_slot() {
            continue; // the PQ key id the migration writes, checked above
        }
        if w.account == subject {
            if is_safe {
                if w.slot == slot_u64(SAFE_NONCE_SLOT) {
                    continue;
                }
                let what = safe_slot_name(w.slot);
                let detail = if w.slot == B256::ZERO {
                    format!(
                        "SAFE {what} CHANGES {} -> {}: whoever wrote it controls ALL funds",
                        short(&Address::from_word(B256::from(w.before))),
                        short(&Address::from_word(B256::from(w.after)))
                    )
                } else {
                    format!("Safe {what} changes: {:#x} -> {:#x}", w.before, w.after)
                };
                out.push(Finding::refuse(RefusalCode::SafeInvariantChanged, detail));
            } else {
                out.push(Finding::refuse(
                    RefusalCode::PolicyViolation,
                    format!("unexpected write to your account's storage slot {}", w.slot),
                ));
            }
        }
        if w.slot == EIP1967_IMPL_SLOT || w.slot == EIP1967_ADMIN_SLOT {
            out.push(Finding::warn(format!("PROXY UPGRADE of {} in this transaction", short(&w.account))));
        }
    }

    for c in &fx.code_changes {
        if c.account == subject {
            out.push(Finding::refuse(
                RefusalCode::AccountCodeChanged,
                format!("your account's code changes ({} -> {})", c.before, c.after),
            ));
        }
    }

    for s in &fx.selfdestructs {
        if *s == subject {
            out.push(Finding::refuse(RefusalCode::PolicyViolation, "SELFDESTRUCT of your account"));
        }
    }

    let unlimited = U256::from(1) << 255;
    for a in &fx.approvals {
        if a.owner == subject && a.amount >= unlimited {
            out.push(Finding::warn(format!(
                "UNLIMITED approval of token {} to {}",
                short(&a.token),
                short(&a.spender)
            )));
        }
    }
    for a in &fx.operator_approvals {
        if a.owner == subject && a.approved {
            out.push(Finding::warn(format!(
                "{} may move ALL your NFTs of {}",
                short(&a.operator),
                short(&a.token)
            )));
        }
    }
    for u in &fx.upgradeable {
        out.push(Finding::warn(format!(
            "calls UPGRADEABLE contract {} (impl {}): it can change after you sign; the lock covers your balances",
            short(&u.proxy),
            short(&u.implementation)
        )));
    }
    out
}
