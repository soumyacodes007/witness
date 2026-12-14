//! Devnet helpers for the demo: deploy from Foundry artifacts, send from Anvil's unlocked
//! accounts, broadcast raw transactions, read receipts, and the "blind wallet" baseline.

use crate::rpc::{Rpc, hex_addr, hex_bytes, hex_u64, q};
use alloy_consensus::{SignableTransaction, TxEip1559, TxEip7702, TxEnvelope};
use alloy_eips::eip2718::Encodable2718;
use alloy_eips::eip7702::Authorization;
use alloy_primitives::{Address, B256, Bytes, TxKind, U256, keccak256};
use alloy_signer::SignerSync;
use alloy_signer_local::PrivateKeySigner;
use anyhow::{Context, Result, anyhow, bail};
use serde_json::{Value, json};
use std::path::PathBuf;
use witness_core::bundle::Fees;

pub struct Chain {
    pub rpc: Rpc,
    pub out_dir: PathBuf,
}

#[derive(Debug, Clone)]
pub struct Receipt {
    pub hash: B256,
    pub status: bool,
    pub block: u64,
    pub gas_used: u64,
    pub contract: Option<Address>,
}

impl Chain {
    pub fn new(url: &str, out_dir: impl Into<PathBuf>) -> Self {
        Chain { rpc: Rpc::new(url), out_dir: out_dir.into() }
    }

    pub fn accounts(&self) -> Result<Vec<Address>> {
        self.rpc.call("eth_accounts", json!([]))?.as_array().ok_or_else(|| anyhow!("eth_accounts"))?.iter().map(hex_addr).collect()
    }

    /// (creation bytecode, deployed bytecode) from `out/<file>/<name>.json`.
    pub fn artifact(&self, file: &str, name: &str) -> Result<(Bytes, Bytes)> {
        let p = self.out_dir.join(file).join(format!("{name}.json"));
        let v: Value = serde_json::from_slice(&std::fs::read(&p).with_context(|| format!("read {}", p.display()))?)?;
        Ok((hex_bytes(&v["bytecode"]["object"])?, hex_bytes(&v["deployedBytecode"]["object"])?))
    }

    pub fn receipt(&self, hash: B256) -> Result<Receipt> {
        for _ in 0..200 {
            let r = self.rpc.call("eth_getTransactionReceipt", json!([hash]))?;
            if !r.is_null() {
                return Ok(Receipt {
                    hash,
                    status: hex_u64(&r["status"])? == 1,
                    block: hex_u64(&r["blockNumber"])?,
                    gas_used: hex_u64(&r["gasUsed"])?,
                    contract: r["contractAddress"].as_str().and_then(|s| s.parse().ok()),
                });
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        bail!("no receipt for {hash}")
    }

    pub fn send(&self, from: Address, to: Option<Address>, value: U256, data: Bytes) -> Result<Receipt> {
        let mut tx = json!({"from": from, "value": format!("{value:#x}"), "data": data, "gas": q(12_000_000)});
        if let Some(t) = to {
            tx["to"] = json!(t);
        }
        let h: B256 = self.rpc.call("eth_sendTransaction", json!([tx]))?.as_str().ok_or_else(|| anyhow!("tx hash"))?.parse()?;
        self.receipt(h)
    }

    pub fn deploy(&self, from: Address, file: &str, name: &str, ctor_args: &[u8]) -> Result<Address> {
        let (mut code, _) = self.artifact(file, name).map(|(c, d)| (c.to_vec(), d))?;
        code.extend_from_slice(ctor_args);
        let r = self.send(from, None, U256::ZERO, code.into())?;
        if !r.status {
            bail!("deploy {name} failed");
        }
        r.contract.ok_or_else(|| anyhow!("no contract address for {name}"))
    }

    pub fn send_raw(&self, raw: &Bytes) -> Result<Receipt> {
        let h: B256 = self.rpc.call("eth_sendRawTransaction", json!([raw]))?.as_str().ok_or_else(|| anyhow!("hash"))?.parse()?;
        self.receipt(h)
    }

    pub fn set_balance(&self, a: Address, wei: U256) -> Result<()> {
        self.rpc.call("anvil_setBalance", json!([a, format!("{wei:#x}")]))?;
        Ok(())
    }

    pub fn mine(&self, n: u64) -> Result<()> {
        self.rpc.call("anvil_mine", json!([q(n)]))?;
        Ok(())
    }

    pub fn nonce(&self, a: Address) -> Result<u64> {
        hex_u64(&self.rpc.call("eth_getTransactionCount", json!([a, "latest"]))?)
    }

    pub fn code_hash(&self, a: Address) -> Result<B256> {
        Ok(keccak256(self.rpc.code(a)?))
    }

    pub fn fees(&self) -> Result<Fees> {
        let gp = self.rpc.gas_price()?;
        Ok(Fees { max_fee_per_gas: gp * 2 + 1_000_000_000, max_priority_fee_per_gas: 1_000_000_000 })
    }
}

/// The baseline "blind" wallet: signs whatever it is handed.
pub struct BlindWallet {
    pub key: PrivateKeySigner,
}

impl BlindWallet {
    pub fn random() -> Self {
        BlindWallet { key: PrivateKeySigner::random() }
    }

    pub fn address(&self) -> Address {
        self.key.address()
    }

    pub fn from_hex(key: &str) -> Result<Self> {
        Ok(BlindWallet { key: key.trim().parse()? })
    }

    /// Contract creation (EIP-1559, `to` = create).
    pub fn sign_create(&self, chain_id: u64, nonce: u64, initcode: Bytes, gas: u64, fees: &Fees) -> Result<Bytes> {
        let tx = TxEip1559 {
            chain_id,
            nonce,
            gas_limit: gas,
            max_fee_per_gas: fees.max_fee_per_gas,
            max_priority_fee_per_gas: fees.max_priority_fee_per_gas,
            to: TxKind::Create,
            value: U256::ZERO,
            access_list: Default::default(),
            input: initcode,
        };
        let sig = self.key.sign_hash_sync(&tx.signature_hash())?;
        let env: TxEnvelope = tx.into_signed(sig).into();
        Ok(env.encoded_2718().into())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn sign_1559(&self, chain_id: u64, nonce: u64, to: Address, value: U256, data: Bytes, gas: u64, fees: &Fees) -> Result<Bytes> {
        let tx = TxEip1559 {
            chain_id,
            nonce,
            gas_limit: gas,
            max_fee_per_gas: fees.max_fee_per_gas,
            max_priority_fee_per_gas: fees.max_priority_fee_per_gas,
            to: TxKind::Call(to),
            value,
            access_list: Default::default(),
            input: data,
        };
        let sig = self.key.sign_hash_sync(&tx.signature_hash())?;
        let env: TxEnvelope = tx.into_signed(sig).into();
        Ok(env.encoded_2718().into())
    }

    pub fn sign_delegation(&self, chain_id: u64, auth_chain_id: u64, nonce: u64, delegate: Address, fees: &Fees) -> Result<Bytes> {
        let auth = Authorization { chain_id: U256::from(auth_chain_id), address: delegate, nonce: nonce + 1 };
        let asig = self.key.sign_hash_sync(&auth.signature_hash())?;
        let tx = TxEip7702 {
            chain_id,
            nonce,
            gas_limit: 120_000,
            max_fee_per_gas: fees.max_fee_per_gas,
            max_priority_fee_per_gas: fees.max_priority_fee_per_gas,
            to: self.address(),
            value: U256::ZERO,
            access_list: Default::default(),
            authorization_list: vec![auth.into_signed(asig)],
            input: Bytes::new(),
        };
        let sig = self.key.sign_hash_sync(&tx.signature_hash())?;
        let env: TxEnvelope = tx.into_signed(sig).into();
        Ok(env.encoded_2718().into())
    }

    pub fn sign_safe_hash(&self, hash: B256) -> Result<Bytes> {
        let sig = self.key.sign_hash_sync(&hash)?;
        Ok(witness_core::device::safe_sig_bytes(&sig))
    }
}

/// Concatenate Safe owner signatures sorted by owner address.
pub fn safe_signatures(mut sigs: Vec<(Address, Bytes)>) -> Bytes {
    sigs.sort_by_key(|(a, _)| *a);
    let mut out = Vec::new();
    for (_, s) in sigs {
        out.extend_from_slice(&s);
    }
    out.into()
}
