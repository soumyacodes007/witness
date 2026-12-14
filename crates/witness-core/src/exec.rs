//! Run one transaction in revm against a [`crate::db::StateSource`] database, with a
//! tracer that records the call tree. Gas price is zero so balance deltas are pure value
//! flows (the on-chain lock measures inside execution, after gas is charged).

#[allow(unused_imports)]
use crate::prelude::*;

use crate::db::DbError;
use alloy_consensus::Header;
use alloy_primitives::{Address, B256, Bytes, Log, U256};
use revm::context::result::{EVMError, ExecutionResult};
use revm::context::{BlockEnv, TxEnv};
use revm::context_interface::ContextTr;
use revm::interpreter::{CallInputs, CallOutcome, CallScheme};
use revm::primitives::TxKind;
use revm::primitives::hardfork::SpecId;
use revm::state::EvmState;
use revm::{Context, Database, InspectEvm, Inspector, MainBuilder, MainContext};

/// Block environment for the simulated next block (N+1) on top of header N's state.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SimEnv {
    pub chain_id: u64,
    pub number: u64,
    pub timestamp: u64,
    pub gas_limit: u64,
    pub coinbase: Address,
    pub prevrandao: B256,
    /// Hegota (EIP-7851, draft): the chain has `SETSELFDELEGATE` (0xA7).
    #[serde(default)]
    pub eip7851: bool,
    #[serde(default)]
    pub spec: crate::policy::EvmSpec,
}

impl SimEnv {
    pub fn from_header(h: &Header, chain_id: u64) -> Self {
        SimEnv {
            chain_id,
            number: h.number + 1,
            timestamp: h.timestamp + 12,
            gas_limit: h.gas_limit,
            coinbase: h.beneficiary,
            prevrandao: h.mix_hash,
            eip7851: false,
            spec: crate::policy::EvmSpec::Prague,
        }
    }

    /// The device's environment: the header plus the forks its config says the chain runs.
    pub fn for_device(h: &Header, cfg: &crate::policy::DeviceConfig) -> Self {
        let mut e = Self::from_header(h, cfg.chain_id);
        e.eip7851 = cfg.hegota.is_some();
        e.spec = cfg.spec;
        e
    }
}

/// EIP-7851 (draft) `SETSELFDELEGATE`.
pub const SETSELFDELEGATE: u8 = 0xA7;
const SSD_ACCESS_GAS: u64 = 100;
const SSD_WRITE_GAS: u64 = 9000;

/// `0xef0101 || delegate`: delegated, with the account's ECDSA key disabled for good.
pub fn ecdsa_disabled_indicator(delegate: Address) -> Bytes {
    let mut v = vec![0xef, 0x01, 0x01];
    v.extend_from_slice(delegate.as_slice());
    v.into()
}

/// `SETSELFDELEGATE` as specified by EIP-7851 (draft): pop a delegate, require the
/// running account (`address(this)`) to hold a 23-byte 0xef0100/0xef0101 indicator,
/// charge 100 (+9000 if the indicator changes) and end the frame like an empty RETURN.
/// The write itself is deferred to the end of the top-level frame; revm never sees it.
/// The [`Tracer`] records it and keeps it only if no enclosing frame reverted.
/// Simplification: the "changes" test compares with the stored code (by hash), not with
/// an earlier pending indicator from the same transaction (gas may differ by 9000 then).
fn set_self_delegate<H: revm::interpreter::Host + ?Sized>(
    c: revm::interpreter::InstructionContext<'_, H, revm::interpreter::interpreter::EthInterpreter>,
) -> revm::interpreter::InstructionExecResult {
    use revm::interpreter::InstructionResult as R;
    use revm::interpreter::interpreter_types::{InputsTr, RuntimeFlag};
    let it = c.interpreter;
    if it.runtime_flag.is_static() {
        return Err(R::StateChangeDuringStaticCall);
    }
    let Some([d]) = it.stack.popn::<1>() else { return Err(R::StackUnderflow) };
    if !it.gas.record_regular_cost(SSD_ACCESS_GAS) {
        return Err(R::OutOfGas);
    }
    let delegate = Address::from_word(B256::from(d));
    let authority = it.input.target_address();
    let Some(code) = c.host.load_account_code(authority) else { return Err(R::FatalExternalError) };
    let code = code.data;
    let is_indicator = code.len() == 23 && code[0] == 0xef && code[1] == 0x01 && (code[2] == 0x00 || code[2] == 0x01);
    if !is_indicator || delegate.is_zero() {
        return Err(R::InvalidFEOpcode);
    }
    // Compare by the account's code hash: revm models 0xef0101 code as 0xef0100 bytes.
    let unchanged = c.host.load_account_code_hash(authority).map(|h| h.data)
        == Some(alloy_primitives::keccak256(ecdsa_disabled_indicator(delegate)));
    if !unchanged && !it.gas.record_regular_cost(SSD_WRITE_GAS) {
        return Err(R::OutOfGas);
    }
    Err(R::Stop)
}

/// A `SETSELFDELEGATE` that took effect: `authority` now has `0xef0101 || delegate`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelfDelegation {
    pub authority: Address,
    pub delegate: Address,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SimTx {
    pub caller: Address,
    pub to: Address,
    pub value: U256,
    pub data: Bytes,
    /// `Some(n)` enforces the sender's nonce; `None` for simulated calls from contracts.
    pub nonce: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallRec {
    pub depth: usize,
    pub scheme: CallScheme,
    pub caller: Address,
    /// Storage/balance context (`address(this)` of the callee frame).
    pub target: Address,
    /// Whose code runs.
    pub code_address: Address,
    pub value: U256,
    pub selector: Option<[u8; 4]>,
    pub reverted: bool,
}

#[derive(Default, Debug)]
pub struct Tracer {
    pub calls: Vec<CallRec>,
    pub selfdestructs: Vec<(Address, Address, U256)>,
    stack: Vec<usize>,
    /// (frames enclosing the opcode, authority, delegate)
    pending: Vec<(Vec<usize>, Address, Address)>,
}

impl Tracer {
    /// Pending `SETSELFDELEGATE`s whose frames all succeeded, last write per account wins.
    fn self_delegations(&self) -> Vec<SelfDelegation> {
        let mut out: Vec<SelfDelegation> = Vec::new();
        for (frames, authority, delegate) in &self.pending {
            if frames.iter().any(|i| self.calls[*i].reverted) {
                continue;
            }
            out.retain(|x| x.authority != *authority);
            out.push(SelfDelegation { authority: *authority, delegate: *delegate });
        }
        out
    }
}

impl<CTX: ContextTr> Inspector<CTX> for Tracer {
    fn call(&mut self, context: &mut CTX, inputs: &mut CallInputs) -> Option<CallOutcome> {
        let input = inputs.input.bytes(context);
        let selector = (input.len() >= 4).then(|| [input[0], input[1], input[2], input[3]]);
        self.stack.push(self.calls.len());
        self.calls.push(CallRec {
            depth: self.stack.len() - 1,
            scheme: inputs.scheme,
            caller: inputs.caller,
            target: inputs.target_address,
            code_address: inputs.bytecode_address,
            value: inputs.call_value(),
            selector,
            reverted: false,
        });
        None
    }

    fn call_end(&mut self, _context: &mut CTX, _inputs: &CallInputs, outcome: &mut CallOutcome) {
        if let Some(i) = self.stack.pop() {
            self.calls[i].reverted = !outcome.result.result.is_ok();
        }
    }

    fn step(&mut self, interp: &mut revm::interpreter::Interpreter, _context: &mut CTX) {
        use revm::interpreter::interpreter_types::{InputsTr, Jumps};
        if interp.bytecode.opcode() != SETSELFDELEGATE {
            return;
        }
        // Recorded before the opcode runs; if it halts, its frame reverts and the entry is dropped.
        if let Ok(d) = interp.stack.peek(0) {
            let authority = interp.input.target_address();
            self.pending.push((self.stack.clone(), authority, Address::from_word(B256::from(d))));
        }
    }

    fn selfdestruct(&mut self, contract: Address, target: Address, value: U256) {
        self.selfdestructs.push((contract, target, value));
    }
}

#[derive(Debug)]
pub struct SimOutput {
    pub success: bool,
    /// Return data, or revert data.
    pub output: Bytes,
    pub gas_used: u64,
    pub logs: Vec<Log>,
    pub state: EvmState,
    pub calls: Vec<CallRec>,
    pub selfdestructs: Vec<(Address, Address, U256)>,
    /// EIP-7851 indicator writes applied at the end of the transaction (success only).
    pub self_delegations: Vec<SelfDelegation>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SimError {
    Db(DbError),
    Invalid(String),
}

pub fn simulate<D: Database<Error = DbError>>(db: D, env: &SimEnv, tx: &SimTx) -> Result<SimOutput, SimError> {
    let mut ctx = Context::mainnet().with_db(db);
    ctx.modify_cfg(|c| {
        c.set_spec_and_mainnet_gas_params(match env.spec {
            crate::policy::EvmSpec::Prague => SpecId::PRAGUE,
            crate::policy::EvmSpec::Osaka => SpecId::OSAKA,
        });
        c.chain_id = env.chain_id;
        c.disable_eip3607 = true;
        c.disable_base_fee = true;
        c.disable_nonce_check = tx.nonce.is_none();
    });
    ctx.modify_block(|b: &mut BlockEnv| {
        b.number = U256::from(env.number);
        b.timestamp = U256::from(env.timestamp);
        b.gas_limit = env.gas_limit;
        b.beneficiary = env.coinbase;
        b.basefee = 0;
        b.difficulty = U256::ZERO;
        b.prevrandao = Some(env.prevrandao);
    });
    let mut evm = ctx.build_mainnet_with_inspector(Tracer::default());
    if env.eip7851 {
        evm.instruction.insert_instruction(SETSELFDELEGATE, revm::interpreter::Instruction::new(set_self_delegate), 0);
    }
    let mut t = TxEnv::default();
    t.tx_type = 0;
    t.caller = tx.caller;
    t.gas_limit = env.gas_limit.min(match env.spec {
        crate::policy::EvmSpec::Prague => 30_000_000,
        crate::policy::EvmSpec::Osaka => revm::primitives::eip7825::TX_GAS_LIMIT_CAP,
    });
    t.gas_price = 0;
    t.kind = TxKind::Call(tx.to);
    t.value = tx.value;
    t.data = tx.data.clone();
    t.nonce = tx.nonce.unwrap_or(0);
    t.chain_id = Some(env.chain_id);
    let out = evm.inspect_tx(t).map_err(|e| match e {
        EVMError::Database(d) => SimError::Db(d),
        other => SimError::Invalid(format!("{other:?}")),
    })?;
    let tracer = core::mem::take(&mut evm.inspector);
    let self_delegations = tracer.self_delegations();
    let (success, output, gas_used, logs) = match out.result {
        ExecutionResult::Success { gas, logs, output, .. } => (true, output.into_data(), gas.tx_gas_used(), logs),
        ExecutionResult::Revert { gas, output, logs } => (false, output, gas.tx_gas_used(), logs),
        ExecutionResult::Halt { reason, gas, logs } => {
            (false, Bytes::from(format!("halt: {reason:?}").into_bytes()), gas.tx_gas_used(), logs)
        }
    };
    Ok(SimOutput {
        success,
        output,
        gas_used,
        logs: if success { logs } else { Vec::new() },
        state: out.state,
        calls: tracer.calls,
        self_delegations: if success { self_delegations } else { Vec::new() },
        selfdestructs: tracer.selfdestructs,
    })
}

#[cfg(all(test, feature = "std"))]
mod tests {
    //! EIP-7851 `SETSELFDELEGATE` semantics on a tiny in-memory state.
    use super::*;
    use revm::bytecode::Bytecode;
    use revm::primitives::StorageKey;
    use revm::state::AccountInfo;
    use std::collections::HashMap;

    #[derive(Default)]
    struct Mem(HashMap<Address, AccountInfo>);

    impl Mem {
        fn put(&mut self, a: Address, code: &[u8]) {
            let info = AccountInfo { balance: U256::from(10u64).pow(U256::from(18)), ..Default::default() };
            let code = Bytes::copy_from_slice(code);
            let mut info = info.with_code(crate::db::bytecode(code.clone()));
            info.code_hash = alloy_primitives::keccak256(&code); // the real hash, as a proof carries
            self.0.insert(a, info);
        }
    }

    impl Database for &Mem {
        type Error = DbError;
        fn basic(&mut self, a: Address) -> Result<Option<AccountInfo>, DbError> {
            Ok(self.0.get(&a).cloned())
        }
        fn code_by_hash(&mut self, h: B256) -> Result<revm::bytecode::Bytecode, DbError> {
            Ok(self.0.values().find(|i| i.code_hash == h).and_then(|i| i.code.clone()).unwrap_or_default())
        }
        fn storage(&mut self, _: Address, _: StorageKey) -> Result<U256, DbError> {
            Ok(U256::ZERO)
        }
        fn block_hash(&mut self, _: u64) -> Result<B256, DbError> {
            Ok(B256::ZERO)
        }
    }

    const CALLER: Address = Address::repeat_byte(0xCA);
    const A: Address = Address::repeat_byte(0xAA); // the delegated EOA (authority)
    const T: Address = Address::repeat_byte(0x77); // the new delegate

    fn ind(prefix: u8, d: Address) -> Vec<u8> {
        let mut v = vec![0xef, 0x01, prefix];
        v.extend_from_slice(d.as_slice());
        v
    }
    /// PUSH20 d SETSELFDELEGATE
    fn ssd(d: Address) -> Vec<u8> {
        let mut v = vec![0x73];
        v.extend_from_slice(d.as_slice());
        v.push(SETSELFDELEGATE);
        v
    }
    /// CALL (0xf1) or STATICCALL (0xfa) `to` with no data, pop, then STOP or REVERT.
    fn call_then(op: u8, to: Address, revert: bool) -> Vec<u8> {
        let mut v = vec![0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0];
        if op == 0xf1 {
            v.extend_from_slice(&[0x60, 0]);
        }
        v.push(0x73);
        v.extend_from_slice(to.as_slice());
        v.extend_from_slice(&[0x5a, op, 0x50]);
        v.extend_from_slice(if revert { &[0x60, 0, 0x60, 0, 0xfd] } else { &[0x00] });
        v
    }

    fn run(db: &Mem, to: Address, on: bool) -> SimOutput {
        let env = SimEnv {
            chain_id: 1,
            number: 1,
            timestamp: 1,
            gas_limit: 30_000_000,
            coinbase: Address::ZERO,
            prevrandao: B256::ZERO,
            eip7851: on,
            spec: crate::policy::EvmSpec::Prague,
        };
        simulate(db, &env, &SimTx { caller: CALLER, to, value: U256::ZERO, data: Bytes::new(), nonce: None }).unwrap()
    }

    fn base(a_prefix: u8) -> Mem {
        let mut m = Mem::default();
        let d1 = Address::repeat_byte(0xD1);
        m.put(d1, &ssd(T));
        m.put(A, &ind(a_prefix, d1));
        m
    }

    #[test]
    fn records_the_write_for_the_running_account() {
        let m = base(0x00);
        let o = run(&m, A, true);
        assert!(o.success);
        assert_eq!(o.self_delegations, vec![SelfDelegation { authority: A, delegate: T }]);
        // deferred: revm state keeps the old indicator
        assert_eq!(o.state[&A].info.code.as_ref().unwrap().original_bytes().to_vec(), ind(0x00, Address::repeat_byte(0xD1)));
    }

    #[test]
    fn no_opcode_before_hegota() {
        let o = run(&base(0x00), A, false);
        assert!(!o.success && o.self_delegations.is_empty());
    }

    #[test]
    fn a_reverted_frame_discards_it() {
        let mut m = base(0x00);
        let x = Address::repeat_byte(0x58);
        let r = Address::repeat_byte(0x52);
        m.put(x, &call_then(0xf1, A, true)); // calls A, then reverts
        m.put(r, &call_then(0xf1, x, false)); // calls X, ignores the failure, succeeds
        let o = run(&m, r, true);
        assert!(o.success);
        assert!(o.self_delegations.is_empty(), "{:?}", o.self_delegations);
        // control: the same path without the revert keeps it
        m.put(x, &call_then(0xf1, A, false));
        assert_eq!(run(&m, r, true).self_delegations.len(), 1);
    }

    #[test]
    fn static_context_halts() {
        let mut m = base(0x00);
        let r = Address::repeat_byte(0x52);
        m.put(r, &call_then(0xfa, A, false));
        let o = run(&m, r, true);
        assert!(o.success && o.self_delegations.is_empty());
    }

    #[test]
    fn plain_contract_or_zero_delegate_halts() {
        let mut m = Mem::default();
        let c = Address::repeat_byte(0xC0);
        m.put(c, &ssd(T)); // code is not a delegation indicator
        assert!(!run(&m, c, true).success);
        let mut m = Mem::default();
        let d0 = Address::repeat_byte(0xD0);
        m.put(d0, &ssd(Address::ZERO));
        m.put(A, &ind(0x00, d0));
        let o = run(&m, A, true);
        assert!(!o.success && o.self_delegations.is_empty());
    }

    #[test]
    fn odd_0xef_code_never_panics() {
        for v in [ind(0x01, T), ind(0x02, T), vec![0xef], vec![0xef, 0x00, 0x01, 0x00]] {
            let _ = crate::db::bytecode(Bytes::from(v));
        }
        let b = crate::db::bytecode(Bytes::from(ind(0x01, T)));
        assert!(b.is_eip7702(), "0xef0101 executes like a 7702 delegation");
    }

    #[test]
    fn write_gas_only_when_the_indicator_changes() {
        // A already holds 0xef0101 || D, and D sets T (change) vs D sets D (no change).
        let d = Address::repeat_byte(0xDD);
        let mut m = Mem::default();
        m.put(d, &ssd(T));
        m.put(A, &ind(0x01, d));
        let change = run(&m, A, true).gas_used;
        m.put(d, &ssd(d));
        let same = run(&m, A, true).gas_used;
        assert_eq!(change - same, SSD_WRITE_GAS);
    }
}
