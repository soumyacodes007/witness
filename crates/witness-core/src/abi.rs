//! Solidity ABI for the lock contracts, the Safe, and the token events we read.

#[allow(unused_imports)]
use crate::prelude::*;

alloy_sol_types::sol! {
    #[derive(Debug, PartialEq, Eq)]
    struct AssetFloor { address token; int256 minDelta; }
    #[derive(Debug, PartialEq, Eq)]
    struct AllowanceCap { address token; address spender; uint256 max; }
    #[derive(Debug, PartialEq, Eq)]
    struct Bounds {
        address account;
        AssetFloor[] floors;
        AllowanceCap[] caps;
        bool lockCode;
        bool lockSafeConfig;
        uint64 deadline;
    }
    #[derive(Debug, PartialEq, Eq)]
    struct Call { address to; uint256 value; bytes data; }

    // WitnessAccount (EIP-7702 delegate)
    function execute(Call[] calls, Bounds b) external payable;
    // WitnessAssert
    function snapshot(Bounds b) external;
    function check(Bounds b) external view;
    error WitnessNoSnapshot(address account);
    error WitnessDeadline(uint64 deadline, uint256 nowTs);
    error WitnessFloor(uint256 index, address token, int256 delta, int256 minDelta);
    error WitnessCap(uint256 index, address token, address spender, uint256 allowance, uint256 max);
    error WitnessCodeChanged(address account, bytes32 before, bytes32 after_);
    error WitnessSafeConfigChanged(address safe, bytes32 before, bytes32 after_);

    // Safe v1.4.1
    #[derive(Debug, PartialEq, Eq)]
    struct SafeTx {
        address to;
        uint256 value;
        bytes data;
        uint8 operation;
        uint256 safeTxGas;
        uint256 baseGas;
        uint256 gasPrice;
        address gasToken;
        address refundReceiver;
        uint256 nonce;
    }
    function execTransaction(
        address to, uint256 value, bytes data, uint8 operation, uint256 safeTxGas,
        uint256 baseGas, uint256 gasPrice, address gasToken, address refundReceiver,
        bytes signatures
    ) external payable returns (bool success);
    function multiSend(bytes transactions) external payable;
    function setup(
        address[] _owners, uint256 _threshold, address to, bytes data, address fallbackHandler,
        address paymentToken, uint256 payment, address paymentReceiver
    ) external;
    function createProxyWithNonce(address _singleton, bytes initializer, uint256 saltNonce)
        external returns (address proxy);

    // ERC-20 / ERC-721
    event Transfer(address indexed from, address indexed to, uint256 value);
    event Approval(address indexed owner, address indexed spender, uint256 value);
    event ApprovalForAll(address indexed owner, address indexed operator, bool approved);
    function balanceOf(address) external view returns (uint256);
    function approve(address spender, uint256 value) external returns (bool);
    function transfer(address to, uint256 value) external returns (bool);
    function mint(address to, uint256 value) external;

    // demo contracts
    function deposit(uint256 amount) external;
    function upgradeTo(address newImpl) external;
    function sweepETH(address to) external;
    function sweepERC20(address token, address to) external;
    function sweep(address token, address to) external;
}

use alloy_primitives::{B256, b256};

/// EIP-1967 implementation slot.
pub const EIP1967_IMPL_SLOT: B256 =
    b256!("360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc");
/// EIP-1967 admin slot.
pub const EIP1967_ADMIN_SLOT: B256 =
    b256!("b53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103");
/// Safe: keccak256("guard_manager.guard.address").
pub const SAFE_GUARD_SLOT: B256 =
    b256!("4a204f620c8c5ccdca3fd54d003badd85ba500436a431f0cbda4f558c93c34c8");
/// Safe: keccak256("fallback_manager.handler.address").
pub const SAFE_FALLBACK_SLOT: B256 =
    b256!("6c9a6c4a39284e37ed1cf53d337577d14212a4870fb976a4366c693b939918d5");
/// Safe storage: slot 5 is the nonce.
pub const SAFE_NONCE_SLOT: u64 = 5;
/// Safe storage: slot 8 is `approvedHashes`.
pub const SAFE_APPROVED_HASHES_SLOT: u64 = 8;
