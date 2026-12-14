//! Anti-rollback for the device's view of the chain.
//!
//! The hardware one-way counter holds a coarse block number (`tip >> shift`); a MAC'd
//! record in RRAM holds the exact tip. On boot the exact tip is trusted only if the
//! record's MAC is valid and it agrees with the counter; otherwise the tip rounds UP to
//! the top of the counter's bucket (LeanKey's block-reservation rule). Order on accept:
//! check → bump counter → persist record → sign.

#[allow(unused_imports)]
use crate::prelude::*;

use alloy_primitives::keccak256;
use std::path::PathBuf;

pub trait Counter {
    fn read(&mut self) -> Result<u64, String>;
    /// Add one; returns the new value. A counter can never go down.
    fn increment(&mut self) -> Result<u64, String>;
}

#[derive(Default, Debug)]
pub struct MemCounter(pub u64);

impl Counter for MemCounter {
    fn read(&mut self) -> Result<u64, String> {
        Ok(self.0)
    }
    fn increment(&mut self) -> Result<u64, String> {
        self.0 += 1;
        Ok(self.0)
    }
}

/// Persistent counter emulation (hosted mode / tests). It offers no decrement.
pub struct FileCounter(pub PathBuf);

impl Counter for FileCounter {
    fn read(&mut self) -> Result<u64, String> {
        match std::fs::read_to_string(&self.0) {
            Ok(s) => s.trim().parse().map_err(|e| format!("counter file: {e}")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(0),
            Err(e) => Err(e.to_string()),
        }
    }
    fn increment(&mut self) -> Result<u64, String> {
        let v = self.read()? + 1;
        let tmp = self.0.with_extension("tmp");
        std::fs::write(&tmp, v.to_string()).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, &self.0).map_err(|e| e.to_string())?;
        Ok(v)
    }
}

pub struct TipStore<C: Counter> {
    ctr: C,
    record: Option<PathBuf>,
    mac_key: [u8; 32],
    shift: u32,
    tip: u64,
    /// Max blocks one header may move the tip forward (bounds counter wear).
    pub max_forward: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TipError {
    Stale { header: u64, tip: u64 },
    TooFarAhead { header: u64, tip: u64 },
    Hardware(String),
}

impl<C: Counter> TipStore<C> {
    fn mac(&self, tip: u64) -> [u8; 32] {
        let mut m = Vec::with_capacity(48);
        m.extend_from_slice(b"WITNESS-TIP-V1");
        m.extend_from_slice(&self.mac_key);
        m.extend_from_slice(&tip.to_be_bytes());
        keccak256(m).0
    }

    pub fn open(mut ctr: C, record: Option<PathBuf>, mac_key: [u8; 32], shift: u32) -> Result<Self, String> {
        let coarse = ctr.read()?;
        let mut s = TipStore { ctr, record, mac_key, shift, tip: 0, max_forward: 100_000 };
        let rounded_up = if coarse == 0 { 0 } else { ((coarse + 1) << shift) - 1 };
        s.tip = rounded_up;
        if let Some(p) = &s.record
            && let Ok(bytes) = std::fs::read(p)
            && bytes.len() == 40
        {
            let tip = u64::from_be_bytes(bytes[..8].try_into().unwrap());
            if bytes[8..] == s.mac(tip) && (tip >> shift) == coarse {
                s.tip = tip;
            }
        }
        Ok(s)
    }

    pub fn tip(&self) -> u64 {
        self.tip
    }

    pub fn check(&self, header: u64) -> Result<(), TipError> {
        if header < self.tip {
            return Err(TipError::Stale { header, tip: self.tip });
        }
        if self.tip != 0 && header - self.tip > self.max_forward {
            return Err(TipError::TooFarAhead { header, tip: self.tip });
        }
        Ok(())
    }

    /// Accept `header` as the new tip: counter first, then the record.
    pub fn advance(&mut self, header: u64) -> Result<(), TipError> {
        self.check(header)?;
        if header == self.tip {
            return Ok(());
        }
        let target = header >> self.shift;
        let hw = |e: String| TipError::Hardware(e);
        while self.ctr.read().map_err(hw)? < target {
            self.ctr.increment().map_err(hw)?;
        }
        if let Some(p) = &self.record {
            let mut b = header.to_be_bytes().to_vec();
            b.extend_from_slice(&self.mac(header));
            let tmp = p.with_extension("tmp");
            std::fs::write(&tmp, &b).map_err(|e| TipError::Hardware(e.to_string()))?;
            std::fs::rename(&tmp, p).map_err(|e| TipError::Hardware(e.to_string()))?;
        }
        self.tip = header;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stale_headers_are_refused_and_tip_survives_reopen() {
        let dir = std::env::temp_dir().join(format!("witness-tip-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let rec = dir.join("tip.bin");
        let ctr = dir.join("ctr.txt");
        let _ = std::fs::remove_file(&rec);
        let _ = std::fs::remove_file(&ctr);
        let mut t = TipStore::open(FileCounter(ctr.clone()), Some(rec.clone()), [7; 32], 4).unwrap();
        t.advance(100).unwrap();
        assert_eq!(t.check(99), Err(TipError::Stale { header: 99, tip: 100 }));
        let t2 = TipStore::open(FileCounter(ctr.clone()), Some(rec.clone()), [7; 32], 4).unwrap();
        assert_eq!(t2.tip(), 100);
        // RRAM rollback: delete the record; the tip rounds up to the bucket top (111)
        std::fs::remove_file(&rec).unwrap();
        let t3 = TipStore::open(FileCounter(ctr), Some(rec), [7; 32], 4).unwrap();
        assert_eq!(t3.tip(), 111);
        assert!(t3.check(100).is_err());
    }
}
