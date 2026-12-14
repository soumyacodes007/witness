// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Bounds, WitnessAssert} from "./WitnessAssert.sol";

struct Call {
    address to;
    uint256 value;
    bytes data;
}

/// EIP-7702 delegate for a Witness-protected EOA. Every transaction the device signs is
/// `account.execute(calls, bounds)` sent by the account to itself: snapshot, run, check.
contract WitnessAccount {
    WitnessAssert public immutable ASSERT;

    error NotSelf();
    error WrongAccount();
    error CallFailed(uint256 index, bytes reason);
    error MigrationFailed();

    /// Where a migrated account keeps its post-quantum key id (keccak256 of the leanSig
    /// public key, the EIP-8141 LEANSPHINCS key id).
    bytes32 public constant PQ_KEY_SLOT = keccak256("witness.pq.key");

    constructor(WitnessAssert a) {
        ASSERT = a;
    }

    function execute(Call[] calldata calls, Bounds calldata b) external payable {
        if (msg.sender != address(this)) revert NotSelf();
        if (b.account != address(this)) revert WrongAccount();
        ASSERT.snapshot(b);
        for (uint256 i = 0; i < calls.length; i++) {
            (bool ok, bytes memory ret) = calls[i].to.call{value: calls[i].value}(calls[i].data);
            if (!ok) revert CallFailed(i, ret);
        }
        ASSERT.check(b);
    }

    /// Hegota (EIP-7851, draft): record the PQ key id, then DELEGATECALL `migrator`, a raw
    /// helper (runtime 0x600035a7) that runs SETSELFDELEGATE(pqAccount). This disables the
    /// account's ECDSA key FOREVER. Callable only by the account itself (via execute), and
    /// the Witness device allows it only into its pinned PQ account with the user's key.
    function migrateToPQ(address migrator, bytes32 pqKey, address pqAccount) external {
        if (msg.sender != address(this)) revert NotSelf();
        bytes32 slot = PQ_KEY_SLOT;
        assembly {
            sstore(slot, pqKey)
        }
        (bool ok,) = migrator.delegatecall(abi.encode(pqAccount));
        if (!ok) revert MigrationFailed();
    }

    receive() external payable {}
}
