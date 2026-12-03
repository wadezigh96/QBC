// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

/// @title IQBCVerifier
/// @notice Seam for an experimental post-quantum authorization verifier.
/// @dev The prototype verifier is QBC-HBS v0, an original experimental
///      hash-based construction. A standardized algorithm (for example
///      ML-DSA) remains a possible future verifier option behind this seam.
interface IQBCVerifier {
    function algorithmId() external view returns (bytes32);
    function version() external view returns (uint32);
    function verify(bytes calldata publicKey, bytes32 intentHash, bytes calldata signature)
        external
        view
        returns (bool);
}

/// @notice Optional extension for stateful one-time-signature verifiers.
/// @dev QBCVault persists `nextLeafIndex` per root key for verifiers that
///      implement this interface and rejects reused, out-of-order, or
///      exhausted leaf indices.
interface IQBCStatefulVerifier {
    function isStateful() external view returns (bool);
    function leafCount(bytes calldata publicKey) external view returns (uint256);
    function signatureLeafIndex(bytes calldata signature) external view returns (uint256);
}
