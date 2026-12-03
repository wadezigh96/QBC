// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {IQBCVerifier, IQBCStatefulVerifier} from "./IQBCVerifier.sol";

/// @title QBCHBSVerifier
/// @notice QBC-HBS v0: original experimental stateful hash-based signature
///         verifier designed for this prototype from first principles.
/// @dev Construction: each one-time leaf holds 67 Keccak-256 hash chains.
///      A 32-byte digest is split into 64 nibbles plus a 3-nibble checksum
///      of the complements; signing reveals each chain value at the position
///      named by its nibble, and verification hashes forward to the
///      committed chain ends. Leaf commitments sit under a Merkle root,
///      which is the public key together with the tree height. Each leaf
///      index may be used exactly once; QBCVault persists the next index.
///      This is an experimental construction based on hash preimage
///      resistance. It is not a standardized or audited algorithm, is not
///      proven quantum-proof forever, and must not secure real funds
///      without independent cryptanalysis and audit.
contract QBCHBSVerifier is IQBCVerifier, IQBCStatefulVerifier {
    uint256 internal constant CHAIN_COUNT = 67;
    uint256 internal constant CHAIN_STEPS = 15;
    uint256 internal constant MAX_HEIGHT = 16;

    bytes32 public immutable override algorithmId;
    uint32 public immutable override version;

    constructor() {
        algorithmId = keccak256("QBC-HBS-V0");
        version = 1;
    }

    function isStateful() external pure override returns (bool) {
        return true;
    }

    function leafCount(bytes calldata publicKey) external pure override returns (uint256) {
        (uint8 height,) = _parsePublicKey(publicKey);
        return uint256(1) << height;
    }

    function signatureLeafIndex(bytes calldata signature) external pure override returns (uint256) {
        if (signature.length < 32) revert InvalidSignatureEncoding();
        return abi.decode(signature[:32], (uint256));
    }

    function verify(bytes calldata publicKey, bytes32 intentHash, bytes calldata signature)
        external
        pure
        override
        returns (bool)
    {
        (bool ok, uint8 height, bytes32 root) = _tryParsePublicKey(publicKey);
        if (!ok) return false;
        uint256 headWords = 1 + CHAIN_COUNT + 1;
        if (signature.length != (headWords + 1 + height) * 32) return false;
        // Require the canonical ABI offset for the dynamic path array.
        if (abi.decode(signature[(headWords - 1) * 32:headWords * 32], (uint256)) != headWords * 32) {
            return false;
        }
        (uint256 leafIndex, bytes32[67] memory revealed, bytes32[] memory path) =
            abi.decode(signature, (uint256, bytes32[67], bytes32[]));
        if (leafIndex >= (uint256(1) << height) || path.length != height) return false;

        uint8[67] memory digits = _digits(intentHash);
        bytes32[67] memory ends;
        for (uint256 i = 0; i < CHAIN_COUNT; i++) {
            ends[i] = _advance(revealed[i], CHAIN_STEPS - digits[i]);
        }
        bytes32 node = keccak256(abi.encodePacked("QBC_HBS_LEAF_V0", uint32(leafIndex), ends));
        uint256 position = leafIndex;
        for (uint256 i = 0; i < path.length; i++) {
            node = position % 2 == 0
                ? keccak256(abi.encodePacked("QBC_HBS_NODE_V0", node, path[i]))
                : keccak256(abi.encodePacked("QBC_HBS_NODE_V0", path[i], node));
            position /= 2;
        }
        return node == root;
    }

    error InvalidPublicKey();
    error InvalidSignatureEncoding();

    function _parsePublicKey(bytes calldata publicKey) internal pure returns (uint8 height, bytes32 root) {
        (bool ok, uint8 parsedHeight, bytes32 parsedRoot) = _tryParsePublicKey(publicKey);
        if (!ok) revert InvalidPublicKey();
        return (parsedHeight, parsedRoot);
    }

    function _tryParsePublicKey(bytes calldata publicKey)
        internal
        pure
        returns (bool ok, uint8 height, bytes32 root)
    {
        if (publicKey.length != 96) return (false, 0, bytes32(0));
        (uint8 keyVersion, uint8 parsedHeight, bytes32 parsedRoot) =
            abi.decode(publicKey, (uint8, uint8, bytes32));
        if (keyVersion != 0 || parsedHeight == 0 || parsedHeight > MAX_HEIGHT) {
            return (false, 0, bytes32(0));
        }
        return (true, parsedHeight, parsedRoot);
    }

    function _digits(bytes32 digest) internal pure returns (uint8[67] memory digits) {
        uint256 checksum = 0;
        for (uint256 i = 0; i < 32; i++) {
            uint8 byteValue = uint8(digest[i]);
            digits[2 * i] = byteValue >> 4;
            digits[2 * i + 1] = byteValue & 0x0f;
            checksum += (CHAIN_STEPS - digits[2 * i]) + (CHAIN_STEPS - digits[2 * i + 1]);
        }
        digits[64] = uint8((checksum >> 8) & 0x0f);
        digits[65] = uint8((checksum >> 4) & 0x0f);
        digits[66] = uint8(checksum & 0x0f);
    }

    function _advance(bytes32 value, uint256 steps) internal pure returns (bytes32) {
        for (uint256 i = 0; i < steps; i++) {
            value = keccak256(abi.encodePacked("QBC_HBS_CHAIN_V0", value));
        }
        return value;
    }
}
