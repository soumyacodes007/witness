use alloy_primitives::{Address, B256, Bytes, U256};
use anyhow::{Context, Result, anyhow, bail};
use serde_json::{Value, json};
use std::cell::Cell;

pub struct Rpc {
    pub url: String,
    id: Cell<u64>,
    agent: ureq::Agent,
}

pub fn hex_u64(v: &Value) -> Result<u64> {
    let s = v.as_str().ok_or_else(|| anyhow!("expected hex string, got {v}"))?;
    Ok(u64::from_str_radix(s.trim_start_matches("0x"), 16)?)
}

pub fn hex_u256(v: &Value) -> Result<U256> {
    let s = v.as_str().ok_or_else(|| anyhow!("expected hex string, got {v}"))?;
    let s = s.trim_start_matches("0x");
    if s.is_empty() {
        return Ok(U256::ZERO);
    }
    Ok(U256::from_str_radix(s, 16)?)
}

pub fn hex_bytes(v: &Value) -> Result<Bytes> {
    let s = v.as_str().ok_or_else(|| anyhow!("expected hex string, got {v}"))?;
    Ok(s.parse()?)
}

pub fn hex_b256(v: &Value) -> Result<B256> {
    let s = v.as_str().ok_or_else(|| anyhow!("expected hex string, got {v}"))?;
    Ok(s.parse()?)
}

pub fn hex_addr(v: &Value) -> Result<Address> {
    let s = v.as_str().ok_or_else(|| anyhow!("expected hex string, got {v}"))?;
    Ok(s.parse()?)
}

pub fn q(n: u64) -> String {
    format!("{n:#x}")
}

impl Rpc {
    pub fn new(url: impl Into<String>) -> Self {
        Rpc {
            url: url.into(),
            id: Cell::new(1),
            agent: ureq::AgentBuilder::new().timeout(std::time::Duration::from_secs(30)).build(),
        }
    }

    pub fn call(&self, method: &str, params: Value) -> Result<Value> {
        let id = self.id.get();
        self.id.set(id + 1);
        let body = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        let resp: Value = self
            .agent
            .post(&self.url)
            .send_json(body)
            .with_context(|| format!("{method} to {}", self.url))?
            .into_json()?;
        if let Some(e) = resp.get("error") {
            bail!("{method}: {e}");
        }
        Ok(resp.get("result").cloned().unwrap_or(Value::Null))
    }

    pub fn block_number(&self) -> Result<u64> {
        hex_u64(&self.call("eth_blockNumber", json!([]))?)
    }

    pub fn balance(&self, a: Address) -> Result<U256> {
        hex_u256(&self.call("eth_getBalance", json!([a, "latest"]))?)
    }

    pub fn code(&self, a: Address) -> Result<Bytes> {
        hex_bytes(&self.call("eth_getCode", json!([a, "latest"]))?)
    }

    pub fn storage_at(&self, a: Address, slot: B256) -> Result<B256> {
        hex_b256(&self.call("eth_getStorageAt", json!([a, slot, "latest"]))?)
    }

    pub fn eth_call(&self, to: Address, data: &Bytes) -> Result<Bytes> {
        hex_bytes(&self.call("eth_call", json!([{"to": to, "data": data}, "latest"]))?)
    }

    pub fn gas_price(&self) -> Result<u128> {
        Ok(hex_u256(&self.call("eth_gasPrice", json!([]))?)?.to::<u128>())
    }

    pub fn chain_id(&self) -> Result<u64> {
        hex_u64(&self.call("eth_chainId", json!([]))?)
    }
}
