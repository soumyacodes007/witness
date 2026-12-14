// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// Stub of the post-quantum account a Witness-protected EOA migrates to under Hegota
/// (EIP-7851 + EIP-8141, drafts). After migration the account holds `0xef0101 || this`:
/// its ECDSA key is dead and only EIP-8141 frame transactions can act for it. The VERIFY
/// frame would check a leanSig signature against the key id in PQ_KEY_SLOT through the
/// LEANSPHINCS verifier (0x81a3) and APPROVE. Neither opcode nor precompile exists on any
/// chain this repo runs on, so this contract only exposes the key id; it is a pinned
/// allowlist target, not a working wallet.
contract WitnessPQAccount {
    bytes32 public constant PQ_KEY_SLOT = keccak256("witness.pq.key");

    function pqKey() external view returns (bytes32 k) {
        bytes32 s = PQ_KEY_SLOT;
        assembly {
            k := sload(s)
        }
    }
}
