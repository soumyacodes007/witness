//! Derive the outcome lock from the verified effects. The screen is rendered from these
//! same bounds, so what the user approves is exactly what the chain enforces.

#[allow(unused_imports)]
use crate::prelude::*;

use crate::abi::{AllowanceCap, AssetFloor, Bounds};
use crate::effects::Effects;
use crate::policy::DeviceConfig;
use alloy_primitives::{Address, I256};

fn floor_for(delta: I256, slippage_bps: u32) -> I256 {
    if delta.is_negative() {
        // allow `slippage_bps` more outflow than simulated
        let extra = delta.unsigned_abs() * alloy_primitives::U256::from(slippage_bps)
            / alloy_primitives::U256::from(10_000u32);
        delta - I256::from_raw(extra)
    } else {
        // inflows are shown but not required (strict_inflow is off in v1)
        I256::ZERO
    }
}

pub fn derive(cfg: &DeviceConfig, fx: &Effects, subject: Address, is_safe: bool, sim_timestamp: u64) -> Bounds {
    let mut floors = vec![AssetFloor { token: Address::ZERO, minDelta: floor_for(fx.eth_delta(subject), cfg.slippage_bps) }];
    for (token, d) in fx.token_deltas(subject) {
        floors.push(AssetFloor { token, minDelta: floor_for(d, cfg.slippage_bps) });
    }
    let mut caps: Vec<AllowanceCap> = Vec::new();
    for a in fx.approvals.iter().filter(|a| a.owner == subject) {
        match caps.iter_mut().find(|c| c.token == a.token && c.spender == a.spender) {
            Some(c) => c.max = a.amount,
            None => caps.push(AllowanceCap { token: a.token, spender: a.spender, max: a.amount }),
        }
    }
    Bounds {
        account: subject,
        floors,
        caps,
        lockCode: true,
        lockSafeConfig: is_safe,
        deadline: sim_timestamp + cfg.deadline_secs,
    }
}
