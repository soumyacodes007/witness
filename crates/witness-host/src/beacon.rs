//! Beacon-node light-client API (untrusted, like everything on the host) → the device's
//! L1 types. The device checks all of it; the host only fetches and reshapes.

use crate::rpc::Rpc;
use alloy_primitives::{B256, Bytes, FixedBytes, U256};
use anyhow::{Context, Result, anyhow, bail};
use serde_json::{Value, json};
use witness_core::bundle::SignedHead;
use witness_core::lightclient::{BeaconHeader, Bootstrap, CommitteeUpdate, ExecHeader, Fork, L1Head, LcHeader};

pub struct Beacon {
    pub url: String,
    agent: ureq::Agent,
}

fn dec(v: &Value) -> Result<u64> {
    v.as_str().ok_or_else(|| anyhow!("expected decimal string, got {v}"))?.parse().context("decimal")
}
fn hx<T: std::str::FromStr>(v: &Value) -> Result<T>
where
    T::Err: std::fmt::Display,
{
    v.as_str().ok_or_else(|| anyhow!("expected hex string, got {v}"))?.parse().map_err(|e| anyhow!("{e}"))
}
fn roots(v: &Value) -> Result<Vec<B256>> {
    v.as_array().ok_or_else(|| anyhow!("expected array"))?.iter().map(hx).collect()
}

fn beacon_header(v: &Value) -> Result<BeaconHeader> {
    Ok(BeaconHeader {
        slot: dec(&v["slot"])?,
        proposer_index: dec(&v["proposer_index"])?,
        parent_root: hx(&v["parent_root"])?,
        state_root: hx(&v["state_root"])?,
        body_root: hx(&v["body_root"])?,
    })
}

fn exec_header(v: &Value) -> Result<ExecHeader> {
    Ok(ExecHeader {
        parent_hash: hx(&v["parent_hash"])?,
        fee_recipient: hx(&v["fee_recipient"])?,
        state_root: hx(&v["state_root"])?,
        receipts_root: hx(&v["receipts_root"])?,
        logs_bloom: hx(&v["logs_bloom"])?,
        prev_randao: hx(&v["prev_randao"])?,
        block_number: dec(&v["block_number"])?,
        gas_limit: dec(&v["gas_limit"])?,
        gas_used: dec(&v["gas_used"])?,
        timestamp: dec(&v["timestamp"])?,
        extra_data: hx(&v["extra_data"])?,
        base_fee_per_gas: U256::from_str_radix(v["base_fee_per_gas"].as_str().unwrap_or("0"), 10)?,
        block_hash: hx(&v["block_hash"])?,
        transactions_root: hx(&v["transactions_root"])?,
        withdrawals_root: hx(&v["withdrawals_root"])?,
        blob_gas_used: dec(&v["blob_gas_used"])?,
        excess_blob_gas: dec(&v["excess_blob_gas"])?,
    })
}

fn lc_header(v: &Value) -> Result<LcHeader> {
    Ok(LcHeader {
        beacon: beacon_header(&v["beacon"])?,
        execution: exec_header(&v["execution"])?,
        execution_branch: roots(&v["execution_branch"])?,
    })
}

/// Network identity the device needs at provisioning.
pub struct NetworkInfo {
    pub genesis_validators_root: B256,
    pub forks: Vec<Fork>,
    pub slots_per_epoch: u64,
    pub epochs_per_period: u64,
    pub sync_committee_size: usize,
}

fn l1_head(d: &Value) -> Result<L1Head> {
    Ok(L1Head {
        attested: lc_header(&d["attested_header"])?,
        finalized: lc_header(&d["finalized_header"])?,
        finality_branch: roots(&d["finality_branch"])?,
        sync_bits: hx::<Bytes>(&d["sync_aggregate"]["sync_committee_bits"])?,
        sync_signature: hx(&d["sync_aggregate"]["sync_committee_signature"])?,
        signature_slot: dec(&d["signature_slot"])?,
    })
}

impl Beacon {
    pub fn new(url: impl Into<String>) -> Self {
        Beacon { url: url.into(), agent: ureq::AgentBuilder::new().timeout(std::time::Duration::from_secs(30)).build() }
    }

    pub fn get(&self, path: &str) -> Result<Value> {
        let r = self.agent.get(&format!("{}{path}", self.url)).set("accept", "application/json").call();
        match r {
            Ok(r) => Ok(r.into_json()?),
            Err(ureq::Error::Status(code, r)) => bail!("GET {path}: {code} {}", r.into_string().unwrap_or_default()),
            Err(e) => bail!("GET {path}: {e}"),
        }
    }

    pub fn network(&self) -> Result<NetworkInfo> {
        let g = self.get("/eth/v1/beacon/genesis")?;
        let spec = self.get("/eth/v1/config/spec")?;
        let fs = self.get("/eth/v1/config/fork_schedule")?;
        let mut forks = vec![];
        for f in fs["data"].as_array().ok_or_else(|| anyhow!("fork schedule"))? {
            forks.push(Fork { epoch: dec(&f["epoch"])?, version: hx::<FixedBytes<4>>(&f["current_version"])? });
        }
        Ok(NetworkInfo {
            genesis_validators_root: hx(&g["data"]["genesis_validators_root"])?,
            forks,
            slots_per_epoch: dec(&spec["data"]["SLOTS_PER_EPOCH"])?,
            epochs_per_period: dec(&spec["data"]["EPOCHS_PER_SYNC_COMMITTEE_PERIOD"])?,
            sync_committee_size: dec(&spec["data"]["SYNC_COMMITTEE_SIZE"])? as usize,
        })
    }

    /// Root of the latest finalized beacon block (what a user would pin as a checkpoint).
    pub fn finalized_root(&self) -> Result<(B256, u64)> {
        let h = self.get("/eth/v1/beacon/headers/finalized")?;
        Ok((hx(&h["data"]["root"])?, dec(&h["data"]["header"]["message"]["slot"])?))
    }

    pub fn bootstrap(&self, root: B256) -> Result<Bootstrap> {
        let v = self.get(&format!("/eth/v1/beacon/light_client/bootstrap/{root}"))?;
        let d = &v["data"];
        let c = &d["current_sync_committee"];
        Ok(Bootstrap {
            header: lc_header(&d["header"])?,
            pubkeys: c["pubkeys"].as_array().ok_or_else(|| anyhow!("pubkeys"))?.iter().map(hx).collect::<Result<_>>()?,
            aggregate_pubkey: hx(&c["aggregate_pubkey"])?,
            committee_branch: roots(&d["current_sync_committee_branch"])?,
        })
    }

    pub fn finality_update(&self) -> Result<L1Head> {
        let v = self.get("/eth/v1/beacon/light_client/finality_update")?;
        l1_head(&v["data"])
    }

    /// The node's best `LightClientUpdate` for `period`: signed by that period's
    /// committee, carrying the next period's committee.
    pub fn committee_update(&self, period: u64) -> Result<CommitteeUpdate> {
        let v = self.get(&format!("/eth/v1/beacon/light_client/updates?start_period={period}&count=1"))?;
        let d = &v.as_array().and_then(|a| a.first()).ok_or_else(|| anyhow!("no update for period {period}"))?["data"];
        let c = &d["next_sync_committee"];
        Ok(CommitteeUpdate {
            head: l1_head(d)?,
            next_pubkeys: c["pubkeys"].as_array().ok_or_else(|| anyhow!("pubkeys"))?.iter().map(hx).collect::<Result<_>>()?,
            next_aggregate_pubkey: hx(&c["aggregate_pubkey"])?,
            next_committee_branch: roots(&d["next_sync_committee_branch"])?,
        })
    }
}

/// RLP of an execution header fetched by hash, checked against that hash.
pub fn header_rlp(rpc: &Rpc, hash: B256) -> Result<Bytes> {
    let v = rpc.call("eth_getBlockByHash", json!([hash, false]))?;
    if v.is_null() {
        bail!("execution node does not have block {hash}");
    }
    let h: alloy_rpc_types_eth::Header = serde_json::from_value(v)?;
    if h.inner.hash_slow() != hash {
        bail!("re-encoded header does not hash to {hash}");
    }
    Ok(alloy_rlp::encode(&h.inner).into())
}

/// The head a host sends to an L1 device: the latest finality update plus the RLP of
/// the finalized execution block it commits to.
pub fn l1_signed_head(beacon: &Beacon, rpc: &Rpc, chain_id: u64) -> Result<(SignedHead, u64)> {
    let u = beacon.finality_update()?;
    let e = &u.finalized.execution;
    let rlp = header_rlp(rpc, e.block_hash)?;
    let n = e.block_number;
    Ok((SignedHead { chain_id, header_rlp: rlp, oracle_sig: Bytes::new(), l1: Some(u) }, n))
}
