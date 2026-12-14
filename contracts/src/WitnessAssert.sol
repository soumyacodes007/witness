// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// Bounds the Witness device derived from a verified simulation. They travel inside the
/// signed transaction, so the signature covers them, and the EVM enforces them.
struct AssetFloor {
    address token; // address(0) = ETH
    int256 minDelta; // post - pre must be >= minDelta
}

struct AllowanceCap {
    address token;
    address spender;
    uint256 max; // allowance(account, spender) after the tx must be <= max
}

struct Bounds {
    address account; // whose outcome is locked
    AssetFloor[] floors;
    AllowanceCap[] caps;
    bool lockCode; // extcodehash(account) must not change during the tx
    bool lockSafeConfig; // account is a Safe: singleton, owners, threshold, guard, fallback unchanged
    uint64 deadline; // block.timestamp <= deadline
}

interface IERC20Min {
    function balanceOf(address) external view returns (uint256);
    function allowance(address, address) external view returns (uint256);
}

interface ISafeMin {
    function getOwners() external view returns (address[] memory);
    function getThreshold() external view returns (uint256);
    function getStorageAt(uint256 offset, uint256 length) external view returns (bytes memory);
}

/// Stateless outside one transaction: `snapshot` records the pre-state in transient
/// storage (EIP-1153), `check` compares the post-state and reverts on any breach.
contract WitnessAssert {
    // keccak256("guard_manager.guard.address")
    uint256 internal constant SAFE_GUARD_SLOT = 0x4a204f620c8c5ccdca3fd54d003badd85ba500436a431f0cbda4f558c93c34c8;
    // keccak256("fallback_manager.handler.address")
    uint256 internal constant SAFE_FALLBACK_SLOT = 0x6c9a6c4a39284e37ed1cf53d337577d14212a4870fb976a4366c693b939918d5;

    error WitnessNoSnapshot(address account);
    error WitnessDeadline(uint64 deadline, uint256 nowTs);
    error WitnessFloor(uint256 index, address token, int256 delta, int256 minDelta);
    error WitnessCap(uint256 index, address token, address spender, uint256 allowance, uint256 max);
    error WitnessCodeChanged(address account, bytes32 before, bytes32 after_);
    error WitnessSafeConfigChanged(address safe, bytes32 before, bytes32 after_);

    function _key(bytes32 tag, address account, address token) internal pure returns (bytes32) {
        return keccak256(abi.encode(tag, account, token));
    }

    function _tstore(bytes32 k, uint256 v) internal {
        assembly {
            tstore(k, v)
        }
    }

    function _tload(bytes32 k) internal view returns (uint256 v) {
        assembly {
            v := tload(k)
        }
    }

    function _balance(address token, address account) internal view returns (uint256) {
        if (token == address(0)) return account.balance;
        return IERC20Min(token).balanceOf(account);
    }

    function _safeConfigHash(address safe) internal view returns (bytes32) {
        ISafeMin s = ISafeMin(safe);
        bytes memory singleton = s.getStorageAt(0, 1);
        bytes memory guard = s.getStorageAt(SAFE_GUARD_SLOT, 1);
        bytes memory fallbackHandler = s.getStorageAt(SAFE_FALLBACK_SLOT, 1);
        return keccak256(abi.encode(singleton, s.getOwners(), s.getThreshold(), guard, fallbackHandler));
    }

    function snapshot(Bounds calldata b) external {
        address a = b.account;
        _tstore(_key("snap", a, address(0)), 1);
        for (uint256 i = 0; i < b.floors.length; i++) {
            // store balance + 1 so that a zero balance is distinguishable from "not recorded"
            _tstore(_key("bal", a, b.floors[i].token), _balance(b.floors[i].token, a) + 1);
        }
        if (b.lockCode) {
            _tstore(_key("code", a, address(0)), uint256(a.codehash));
        }
        if (b.lockSafeConfig) {
            _tstore(_key("safe", a, address(0)), uint256(_safeConfigHash(a)));
        }
    }

    function check(Bounds calldata b) external view {
        address a = b.account;
        if (_tload(_key("snap", a, address(0))) != 1) revert WitnessNoSnapshot(a);
        if (block.timestamp > b.deadline) revert WitnessDeadline(b.deadline, block.timestamp);
        for (uint256 i = 0; i < b.floors.length; i++) {
            address token = b.floors[i].token;
            uint256 pre = _tload(_key("bal", a, token)) - 1;
            uint256 post = _balance(token, a);
            int256 delta = int256(post) - int256(pre);
            if (delta < b.floors[i].minDelta) revert WitnessFloor(i, token, delta, b.floors[i].minDelta);
        }
        for (uint256 i = 0; i < b.caps.length; i++) {
            AllowanceCap calldata c = b.caps[i];
            uint256 al = IERC20Min(c.token).allowance(a, c.spender);
            if (al > c.max) revert WitnessCap(i, c.token, c.spender, al, c.max);
        }
        if (b.lockCode) {
            bytes32 before = bytes32(_tload(_key("code", a, address(0))));
            if (a.codehash != before) revert WitnessCodeChanged(a, before, a.codehash);
        }
        if (b.lockSafeConfig) {
            bytes32 before = bytes32(_tload(_key("safe", a, address(0))));
            bytes32 after_ = _safeConfigHash(a);
            if (after_ != before) revert WitnessSafeConfigChanged(a, before, after_);
        }
    }
}
