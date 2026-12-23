// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title IVeriPackVerifier
/// @notice EVM 0x02 SHA-256 precompile verifier interface for VeriPack Layer 2
///         EIP-7495/7916 hash_tree_root & field-level valueRedacted multiproofs.
///         Target: < 150,000 gas (Gate B4).
interface IVeriPackVerifier {
    function verifyMultiproof(
        bytes32 root,
        uint256[] calldata generalizedIndices,
        bytes32[] calldata leafChunks,
        bytes32[] calldata proofSiblings
    ) external view returns (bool valid);
}
