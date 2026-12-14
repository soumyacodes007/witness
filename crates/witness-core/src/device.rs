//! The device: verify (no key) then sign (key, screen, button).
//!
//! [`verify_and_analyze`] is everything the sandboxed `witness-verify` process does.
//! [`Signer`] is the trusted `witness-signer` process: it re-derives the plan from the
//! intent and the bounds, renders the screen itself, asks the user, advances the
//! anti-rollback tip, and only then signs.

#[allow(unused_imports)]
use crate::prelude::*;

#[allow(unused_imports)]
use crate::analysis::{self, Analysis, Plan};
use crate::bundle::{BUNDLE_VERSION, Intent, ProofBundle, SafeTxFields};
use crate::db::ProvenSource;
use crate::exec::SimEnv;
use crate::header;
#[allow(unused_imports)]
use crate::policy::{self, DeviceConfig};
use crate::proofs;
use crate::refusal::{Refusal, RefusalCode};
#[allow(unused_imports)]
use crate::screen::{self, Screen};
#[allow(unused_imports)]
use crate::wrap;
use alloy_primitives::{Address, B256, Bytes};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignOutcome {
    /// A raw signed transaction (EIP-1559 or EIP-7702) ready to broadcast.
    SignedTx { raw: Bytes, tx_hash: B256 },
    /// The device's owner signature over the *wrapped* Safe transaction.
    SafeSignature { safe: Address, wrapped: SafeTxFields, safe_tx_hash: B256, signature: Bytes },
    Refused(Refusal),
    /// The user pressed reject.
    Rejected,
}

pub struct Verified {
    pub analysis: Analysis,
    pub head_number: u64,
}

/// Verify side: header (L0 oracle) → tip check → proofs → analysis. Holds no key.
pub fn verify_and_analyze(
    cfg: &DeviceConfig,
    device: Address,
    tip: u64,
    bundle: &ProofBundle,
    intent: &Intent,
) -> Result<Verified, Refusal> {
    if bundle.version != BUNDLE_VERSION {
        return Err(Refusal::new(RefusalCode::Malformed, format!("bundle version {}", bundle.version)));
    }
    let head = header::verify_head_cfg(&bundle.head, cfg)?;
    if head.header.number < tip {
        return Err(Refusal::new(
            RefusalCode::StaleHeader,
            format!("header is block {} but this device already saw block {tip}", head.header.number),
        ));
    }
    let state = proofs::verify_bundle(head.header.state_root, bundle)?;
    let src = ProvenSource { state: &state, head_number: head.header.number, head_hash: head.hash };
    let env = SimEnv::for_device(&head.header, cfg);
    let mut analysis = analysis::analyze(cfg, device, &env, intent, &src)?;
    analysis.anchor = head.anchor;
    Ok(Verified { analysis, head_number: head.header.number })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Approve,
    Reject,
}

/// The device's screen and buttons.
pub trait Ui {
    fn show(&mut self, screen: &Screen);
    /// Block until the user presses a button.
    fn ask(&mut self, prompt: &str) -> Decision;
}

#[cfg(feature = "std")]
pub use signer::{Signer, safe_sig_bytes};

/// The key-holding half. Needs `std` (the key type and the file-backed tip record);
/// the verify half above builds without it.
#[cfg(feature = "std")]
mod signer {
    use super::*;
    use crate::tip::{Counter, TipError, TipStore};
    use alloy_consensus::{SignableTransaction, TxEnvelope};
    use alloy_eips::eip2718::Encodable2718;
    use alloy_signer::SignerSync;
    use alloy_signer_local::PrivateKeySigner;

    pub struct Signer<C: Counter> {
        pub cfg: DeviceConfig,
        key: PrivateKeySigner,
        pub tip: TipStore<C>,
    }

    impl<C: Counter> Signer<C> {
        pub fn new(cfg: DeviceConfig, key: PrivateKeySigner, tip: TipStore<C>) -> Self {
            Signer { cfg, key, tip }
        }

        pub fn address(&self) -> Address {
            self.key.address()
        }

        /// Move the L1 anchor to the next sync-committee period. The device checks the
        /// update itself ([`crate::lightclient::rotate`]); nothing is taken from the host.
        pub fn rotate_l1(&mut self, u: &crate::lightclient::CommitteeUpdate) -> Result<u64, Refusal> {
            let Some(a) = &self.cfg.l1 else {
                return Err(Refusal::new(RefusalCode::Unsupported, "device has no L1 anchor"));
            };
            let next = crate::lightclient::rotate(a, u)?;
            let p = next.period;
            self.cfg.l1 = Some(next);
            Ok(p)
        }

        /// Full request: verify, show, confirm, sign. In hosted mode the verify half runs in
        /// a separate process; this in-process path is used by tests and the plain-Rust demo.
        pub fn handle(&mut self, bundle: &ProofBundle, intent: &Intent, ui: &mut dyn Ui) -> SignOutcome {
            match verify_and_analyze(&self.cfg, self.address(), self.tip.tip(), bundle, intent) {
                Ok(v) => self.decide(intent, &v.analysis, v.head_number, ui),
                Err(r) => {
                    ui.show(&Screen { title: "REFUSED".into(), lines: vec![r.to_string()] });
                    SignOutcome::Refused(r)
                }
            }
        }

        /// Signer side: given the verified analysis, render, ask, advance tip, sign.
        pub fn decide(&mut self, intent: &Intent, a: &Analysis, head_number: u64, ui: &mut dyn Ui) -> SignOutcome {
            let scr = screen::render(intent, a);
            ui.show(&scr);
            if let Some(r) = a.refusal() {
                return SignOutcome::Refused(r);
            }
            // Re-derive what to sign from (intent, bounds, gas); never trust a prebuilt tx.
            let plan = match (intent, &a.bounds) {
                (Intent::Delegate7702 { nonce, auth_chain_id, delegate, fees }, None) => {
                    Plan::Delegate { nonce: *nonce, auth_chain_id: *auth_chain_id, delegate: *delegate, fees: fees.clone() }
                }
                (_, Some(b)) => match analysis::plan_for(&self.cfg, intent, b, a.wrapped_gas) {
                    Ok(p) => p,
                    Err(r) => return SignOutcome::Refused(r),
                },
                _ => return SignOutcome::Refused(Refusal::new(RefusalCode::Malformed, "no bounds for this intent")),
            };
            if a.plan.as_ref() != Some(&plan) {
                return SignOutcome::Refused(Refusal::new(RefusalCode::Malformed, "verify and signer disagree on the plan"));
            }
            if ui.ask("approve?") != Decision::Approve {
                return SignOutcome::Rejected;
            }
            if policy::has_warnings(&a.findings) && ui.ask("warnings above: approve again?") != Decision::Approve {
                return SignOutcome::Rejected;
            }
            // EIP-8310-style order: advance the anti-rollback tip (counter, then record), then sign.
            if let Err(e) = self.tip.advance(head_number) {
                let r = match e {
                    TipError::Stale { header, tip } => {
                        Refusal::new(RefusalCode::StaleHeader, format!("header {header} older than tip {tip}"))
                    }
                    other => Refusal::new(RefusalCode::StaleHeader, format!("{other:?}")),
                };
                return SignOutcome::Refused(r);
            }
            match self.sign_plan(&plan) {
                Ok(o) => o,
                Err(r) => SignOutcome::Refused(r),
            }
        }

        fn sign_plan(&self, plan: &Plan) -> Result<SignOutcome, Refusal> {
            let err = |e: alloy_signer::Error| Refusal::new(RefusalCode::Malformed, format!("signing: {e}"));
            match plan {
                Plan::Account { nonce, gas, fees, calldata } => {
                    let tx = wrap::account_tx(self.cfg.chain_id, *nonce, self.address(), calldata.clone(), *gas, fees);
                    let sig = self.key.sign_hash_sync(&tx.signature_hash()).map_err(err)?;
                    let env: TxEnvelope = tx.into_signed(sig).into();
                    Ok(SignOutcome::SignedTx { raw: env.encoded_2718().into(), tx_hash: *env.tx_hash() })
                }
                Plan::Delegate { nonce, auth_chain_id, delegate, fees } => {
                    let auth = wrap::delegation(*auth_chain_id, *delegate, *nonce);
                    let asig = self.key.sign_hash_sync(&auth.signature_hash()).map_err(err)?;
                    let mut tx = wrap::delegation_tx_unsigned(self.cfg.chain_id, *nonce, self.address(), fees);
                    tx.authorization_list = vec![auth.into_signed(asig)];
                    let sig = self.key.sign_hash_sync(&tx.signature_hash()).map_err(err)?;
                    let env: TxEnvelope = tx.into_signed(sig).into();
                    Ok(SignOutcome::SignedTx { raw: env.encoded_2718().into(), tx_hash: *env.tx_hash() })
                }
                Plan::Safe { safe, safe_tx, hash } => {
                    let sig = self.key.sign_hash_sync(hash).map_err(err)?;
                    Ok(SignOutcome::SafeSignature {
                        safe: *safe,
                        wrapped: analysis::from_safe_tx(safe_tx),
                        safe_tx_hash: *hash,
                        signature: safe_sig_bytes(&sig),
                    })
                }
            }
        }
    }

    /// Safe ECDSA signature encoding: r ‖ s ‖ v with v ∈ {27, 28}.
    pub fn safe_sig_bytes(sig: &alloy_primitives::Signature) -> Bytes {
        let mut out = Vec::with_capacity(65);
        out.extend_from_slice(&sig.r().to_be_bytes::<32>());
        out.extend_from_slice(&sig.s().to_be_bytes::<32>());
        out.push(27 + sig.v() as u8);
        out.into()
    }
}
