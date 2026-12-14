//! What the device screen shows. Rendered by the signer from structured effects and the
//! bounds struct itself, never from free text produced by the verify process.

#[allow(unused_imports)]
use crate::prelude::*;

use crate::abi::Bounds;
use crate::analysis::Analysis;
use crate::bundle::Intent;
use crate::policy::{Level, short};
use alloy_primitives::{Address, I256, U256};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Screen {
    pub title: String,
    pub lines: Vec<String>,
}

pub fn fmt_eth(v: U256) -> String {
    let wei = U256::from(10u64).pow(U256::from(18));
    let whole = v / wei;
    let frac = (v % wei) / U256::from(10u64).pow(U256::from(12));
    format!("{whole}.{frac:06} ETH")
}

fn fmt_delta_eth(d: I256) -> String {
    let s = if d.is_negative() { "-" } else { "+" };
    format!("{s}{}", fmt_eth(d.unsigned_abs()))
}

fn fmt_units(d: I256) -> String {
    let s = if d.is_negative() { "-" } else { "+" };
    format!("{s}{} units", d.unsigned_abs())
}

fn amount(v: U256) -> String {
    if v >= (U256::from(1) << 255) { "UNLIMITED".to_string() } else { v.to_string() }
}

pub fn render_bounds(b: &Bounds) -> Vec<String> {
    let mut l = vec!["LOCKED ON-CHAIN (reverts if broken):".to_string()];
    for f in &b.floors {
        let lose = if f.minDelta.is_negative() { f.minDelta.unsigned_abs() } else { U256::ZERO };
        if f.token == Address::ZERO {
            l.push(format!("  ETH: you lose at most {}", fmt_eth(lose)));
        } else {
            l.push(format!("  token {}: you lose at most {} units", short(&f.token), lose));
        }
    }
    for c in &b.caps {
        l.push(format!("  allowance of token {} to {} <= {}", short(&c.token), short(&c.spender), amount(c.max)));
    }
    if b.lockCode {
        l.push("  your account's code: unchanged".into());
    }
    if b.lockSafeConfig {
        l.push("  Safe owners/threshold/implementation/guard: unchanged".into());
    }
    l.push(format!("  valid until t={}", b.deadline));
    l
}

pub fn render(intent: &Intent, a: &Analysis) -> Screen {
    let title = match intent {
        Intent::Account { to, .. } => format!("SIGN from your account -> {}", short(to)),
        Intent::Delegate7702 { delegate, auth_chain_id, .. } => {
            format!("DELEGATE your account to {} (chain {auth_chain_id})", short(delegate))
        }
        Intent::SafeTx { safe, tx, .. } => format!(
            "SAFE {} {} -> {}",
            short(safe),
            if tx.operation == 1 { "DELEGATECALL" } else { "CALL" },
            short(&tx.to)
        ),
    };
    let mut lines = Vec::new();
    let fx = &a.effects;
    let who = a.subject;
    lines.push(if a.anchor.is_empty() {
        format!("block {} (verified)", a.env.number - 1)
    } else {
        format!("block {} (verified, {})", a.env.number - 1, a.anchor)
    });
    lines.push("WHAT HAPPENS (simulated on proven state):".into());
    let d = fx.eth_delta(who);
    if !d.is_zero() {
        lines.push(format!("  ETH {}", fmt_delta_eth(d)));
    }
    for (tok, d) in fx.token_deltas(who) {
        lines.push(format!("  token {} {}", short(&tok), fmt_units(d)));
    }
    for ap in fx.approvals.iter().filter(|x| x.owner == who) {
        lines.push(format!("  approve {} to spend {} of token {}", short(&ap.spender), amount(ap.amount), short(&ap.token)));
    }
    for c in fx.code_changes.iter().filter(|c| c.account == who) {
        match intent {
            Intent::Delegate7702 { delegate, .. } => {
                lines.push(format!("  your account will run the code of {}", short(delegate)))
            }
            _ => lines.push(format!("  code of {} -> {}", short(&c.account), c.after)),
        }
    }
    for d in fx.delegation_changes.iter().filter(|d| d.account == who) {
        lines.push(format!("  ECDSA KEY DISABLED FOREVER; account now runs {} (EIP-7851)", short(&d.delegate)));
    }
    if lines.len() == 2 {
        lines.push("  no balance changes".into());
    }
    for f in &a.findings {
        let tag = match f.level {
            Level::Refuse(_) => "!! REFUSE",
            Level::Warn => "!  WARN",
            Level::Info => "   note",
        };
        lines.push(format!("{tag}: {}", f.text));
    }
    if let Some(b) = &a.bounds {
        lines.extend(render_bounds(b));
    }
    Screen { title, lines }
}
