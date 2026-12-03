// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {IQBCVerifier} from "../../src/IQBCVerifier.sol";

/// @notice TEST ONLY. This is not post-quantum cryptography and must never secure real funds.
/// @dev Anyone who knows the public key can compute this mock signature.
contract MockVerifier is IQBCVerifier {
    bytes32 public immutable override algorithmId;
    uint32 public immutable override version;

    constructor(bytes32 algorithmId_, uint32 version_) {
        algorithmId = algorithmId_;
        version = version_;
    }

    function verify(bytes calldata publicKey, bytes32 intentHash, bytes calldata signature)
        external
        pure
        override
        returns (bool)
    {
        return signature.length == 32
            && keccak256(signature) == keccak256(abi.encodePacked(mockSignature(publicKey, intentHash)));
    }

    function mockSignature(bytes memory publicKey, bytes32 intentHash) public pure returns (bytes memory) {
        return abi.encodePacked(keccak256(abi.encodePacked("MOCK_QBC_SIGNATURE_ONLY_FOR_TESTS", publicKey, intentHash)));
    }
}
