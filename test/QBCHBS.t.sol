// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {QBCVault} from "../src/QBCVault.sol";
import {QBCHBSVerifier} from "../src/QBCHBSVerifier.sol";

interface VmHBS {
    function warp(uint256) external;
    function deal(address, uint256) external;
    function expectRevert(bytes4) external;
    function chainId(uint256) external;
}

/// @notice QBC-HBS v0 tests. The embedded vector was produced by the Python
///         client (seed 0x00..0x1f, height 2, golden intent digest) and is
///         also asserted in the Rust client tests.
contract QBCHBSTest {
    VmHBS internal constant vm = VmHBS(address(uint160(uint256(keccak256("hevm cheat code")))));
    bytes32 internal constant GOLDEN_DIGEST =
        bytes32(0x0fb3a38c5cf0cb42a391df049d0d71700ae71ca5051c56bbcb68efef22101ae6);
    bytes internal constant GOLDEN_PUBLIC_KEY = hex"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000025d23064eec7070f3f470dc3d49b87612238617f5c3b6417c0b770e3d7c068c9c";
    bytes internal constant GOLDEN_SIGNATURE = hex"00000000000000000000000000000000000000000000000000000000000000006111f14fc5cc1831d4d45063a3543956a28f82bd77266582b5479dfbc94856f8cf09cd5f45b0c6b2f0d47dc33038759c558240a331833bc81d4b9f970f475e47614d7767ae102d48b49d37f6c36ec7dcc8c2690fd2edeffeea90173e4896230ccd8abf2d1f9a043950cb77082f1a291a6b4532a5752ccb9ecbd6780d95e5a435ee3307c31a3ef7bb61d8d96f2af0091904feeda21ce2175f6c40cbee036c7c0e33ad0199689b89b9505c0144d28c214b1a510665de78e550047e8e1a635893a9b0d5fc0c329387fce6063fa43be2b85afc75fab51544d6c10fde83e84afb9fd7ac2099bae917e7492d590da86b764868866178140d6499923b4eb9847d7fb96c5048f423e016330368d8e24bb5969387856997b2ebadb681887a41b175e84aca6592c6619b20caa0e82f81dd2d982c9744e2f6ba7d06413950d29759e404967403fbb278e89747ae39c855b7a484af36be906ac22e66f4a2369c1fdd8df6a3752ecf2ff936b3c6585522721dae4ef36e5ecd37614ee2a99a35be0b09fe338acea1a758c7168db4ff57fc687c5e1e16ba7dadf9c1a3b885e51cd175ecac59aa9cb52365e7b0084951f294bf82993e382dca8802e86d12e5f510498e36a7cdce09f7575631b4aa16bf2dea0d7b28a0c5f519bec8d186be29572108e0b26a2dad1c65ebd24d06e675ab851fe626eb261e42edeba893a2bd8e264067f49578b8bc8cc41e92194d82ff51a64722e2b2ab17c99f1fbaa436a8f76a91f832e672e3fc5660ff81e71dab025f73052d2ffcd18d75f281a65ce6b39728e927c0e820d86106501418a7903538fc17e4cacfb96528e6a762a63d3ea92cfac055cac37d226f98f101073323dea0dd6ccd47e220f6cde515741a0fde91c7e71613165aa8cd583a25a0370ea27a9358a8bf991e7e28cde777d65997d606ef1731f3e6f02306c5a07b6f2b6c40525b616d38382fefff19fdcadad965bf7689ef3ed741efb8a8bdd34bb1d2d31ef014f9c466c1fb37c8e83c6437b65d0c9cee946783226c5db31322e7db8bb347dae2fe6e87c11d54b2a1483af95c19aaf9840ca7da6e24e772ea347a9c8e5b65dbbc0dcd11526c60f3902c6823962d3d73088acb8fb2614c2aeea16d41ecf420e15a5f495c02f0365e96ce21550b9b710121c7d4105674053b5edae764fb14a4b7757ffe575b64567b487355708299e08be4d3a45dfd3a647580742cbabc0df874b446430033198ded5d9ae4c318566a22d1fa2623caf5425cd3f55f0b5dfb778db15b4d5f08d35a71dfeed25a670f37591fb5522c5d8f1f4c441e548950464748e6b0c8c4d34ed723af67ccee87a92c2ebe6b8938937cf3c06487bc40d12453c9807433e046cbcb98dce9012f47c736ca3e9166ce3172ffa527ad3265b135a694bc1c712d436b92fab602f6a1a50fc4335d558bd5520f3d83e54b761d0fb920a38444793b48f2c487c1a92627da036999db87edcfa855b30804d91ca5fd3f22388e9df88d7b81d623b51d553a2cc5e9c24d5e1c1639b28c4e97e05b072de7649ccfbce2d613af84a7513e47ae11e4c9bcb5704be38a5da32f810e26863da44f39590bcd98b738dce4ef87e0f68d943d2a9447b8df8e800fde526f6633e428a5a088044d26f58195fa814a9addeed1dd86de427868db750a0a913fb997264e5916a482865838d25581bc529fa91d063384be69374621fa5812f31fe9db8ca1292f038b214b1c6f5f9f013fa2ab17b16f71808e1ddb36b812cbe269c15a5871d415b575a09f910f6372c7fcc081ccf595d047e1282da68e960a8cc5c67e2b1d14079d35425c80d02562e2578fcb1c2bfcf29ad81662d22c4409eeecf6ba2bcb08046af08def113aa5bde64cc9efa0539f42c97e4a1204c9b07f82b2cfe071105e128e968540e255d8f6ace5014cdd7236f0b6bdd4e2966f54ad5184ebd7c3ae501be6eeffb3ffa9c4bbd0d7f15e6ec5a8ec0c0c70c94779ab1498d492a03dc13fa7f78ff66d15a5269a37af4974525e7a5bd14d7bfe3c846a5aaaf18684c4960017fe267a9ed93a6911bc38b384ac08a8c91d6b451baf7077c8be04cc6b49013b52320e6548024f497b482816e26bd4cd94bd1ddaf23e724d08936f6344c081f3f86821b7930cfda40679ab4babfdb344268503523ab3a79d2b8be19d0fc89358e0467fbbb2dceb956ddbb641634116a8f04d8758ad83e0cd89266a73f6c191767baee2ec85f39dafae7cbadc5b8e57bde5659cfa7fe57dc432344e233d9691abe7db81c8d544e71b260ecc32da87d9787c136377d230b1a5cdf04bce52f5502c04504671395f7b615cc1bdf0170cfc0cee78358fcd8b933c7524725cec330ca95c5de9512225dee9afc6e0e75ea24591a3b98577a820af099bee7354e16c5bdeb001b0cc9639d7fdfb880764a24d29b7af1ee565dde2f7240324f476b52b98972ea1edd9ac09c785082a11631e408c0cc0c91d612c967e5fce72ab635c7f2dae9a32e5749b72246585d8fc5d6f6fe7b1e97bef4db0b9d6e3946299edac7c5bef362ba380c7ede1f00086e3bfb61ef06d3cf3fb036d970d1de15a4894108a2bf93064c8d8d9ee6c8f7491b2d520238f022e1f104985e5cb9ca487e11ed43d38c017fba7bbbce86861723a5dfa7e65d5efad8cc0acf4f73c3e619a77eea7ebaf8364b3051adf3fbefbbcc2be0c8c8a4bcd0b2b62c9c2aa7f8ef92b63fe4da61ccb25fc273ed064ef5b566a18ba8a6d644f99f8a01742f01d4f2b2e0f232269c2754e962d883c836d164a54bb2c5fab5c1fd12b378cf36edbd4f90080eed5dcf467129ee409bf68861c52cfcbffd41b670a656d0f3934e5970cbbc68c536775ed3ba2d5fd71ea1ee0a5faa7f9cd5d3438d4e42a98af29a402c41c62e2f1513f815e6bd44e55c1e1257af907ef118d44f75a5965c233f865360432f3919ff162b8024158693738389ec3b12bfe124abd19e13eac8cb19a39de18926e1e96b7e80bb95ff80ce21b81875af9696300d92548d0b834e1d90fa56b0281731200000000000000000000000000000000000000000000000000000000000008a0000000000000000000000000000000000000000000000000000000000000000271f111abcde0123457423d4e535a17558b0f56f447cd5dab8563e861059681d4f684ccdadca1d5bf5605ce0f2604062368f2a396a3ea6ae40cbc7c75b33f9f93";
    bytes internal constant OTHER_PUBLIC_KEY = hex"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000020975cce4961e27ace100729cab30d16c54fe96bf1a8a2bd692f89fb5b2d6c83f";

    QBCHBSVerifier internal verifier;

    function setUp() public {
        vm.chainId(97);
        vm.warp(1_000_000);
        verifier = new QBCHBSVerifier();
    }

    function test_VerifierAcceptsCrossLanguageVector() public view {
        assert(verifier.verify(GOLDEN_PUBLIC_KEY, GOLDEN_DIGEST, GOLDEN_SIGNATURE));
        assert(verifier.leafCount(GOLDEN_PUBLIC_KEY) == 4);
        assert(verifier.signatureLeafIndex(GOLDEN_SIGNATURE) == 0);
    }

    function test_VerifierRejectsTampering() public view {
        // Tampered digest
        assert(!verifier.verify(GOLDEN_PUBLIC_KEY, keccak256("tampered"), GOLDEN_SIGNATURE));
        // Wrong root
        assert(!verifier.verify(OTHER_PUBLIC_KEY, GOLDEN_DIGEST, GOLDEN_SIGNATURE));
        // Tampered revealed chain value
        bytes memory badSig = GOLDEN_SIGNATURE;
        badSig[40] = bytes1(uint8(badSig[40]) ^ 0xff);
        assert(!verifier.verify(GOLDEN_PUBLIC_KEY, GOLDEN_DIGEST, badSig));
        // Tampered Merkle path (last byte)
        bytes memory badPath = GOLDEN_SIGNATURE;
        badPath[badPath.length - 1] = bytes1(uint8(badPath[badPath.length - 1]) ^ 0xff);
        assert(!verifier.verify(GOLDEN_PUBLIC_KEY, GOLDEN_DIGEST, badPath));
        // Wrong leaf index word
        bytes memory badIndex = GOLDEN_SIGNATURE;
        badIndex[31] = bytes1(uint8(1));
        assert(!verifier.verify(GOLDEN_PUBLIC_KEY, GOLDEN_DIGEST, badIndex));
    }

    // --- Vault integration with a Solidity-side test signer mirroring the
    //     client construction (seed-derived chains, height 2, 4 leaves). ---

    bytes32 internal constant SEED = bytes32(uint256(0x5eed));
    bytes32 internal constant KEY_ID = keccak256("hbs-root-1");
    address internal constant RECIPIENT = address(0xBEEF);

    function _chainStart(uint32 leaf, uint16 chain) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked("QBC_HBS_SECRET_V0", SEED, uint8(2), leaf, chain));
    }

    function _advance(bytes32 value, uint256 steps) internal pure returns (bytes32) {
        for (uint256 i = 0; i < steps; i++) {
            value = keccak256(abi.encodePacked("QBC_HBS_CHAIN_V0", value));
        }
        return value;
    }

    function _leaf(uint32 leaf) internal pure returns (bytes32) {
        bytes32[67] memory ends;
        for (uint16 chain = 0; chain < 67; chain++) {
            ends[chain] = _advance(_chainStart(leaf, chain), 15);
        }
        return keccak256(abi.encodePacked("QBC_HBS_LEAF_V0", leaf, ends));
    }

    function _publicKey() internal pure returns (bytes memory) {
        bytes32 left = keccak256(abi.encodePacked("QBC_HBS_NODE_V0", _leaf(0), _leaf(1)));
        bytes32 right = keccak256(abi.encodePacked("QBC_HBS_NODE_V0", _leaf(2), _leaf(3)));
        bytes32 root = keccak256(abi.encodePacked("QBC_HBS_NODE_V0", left, right));
        return abi.encode(uint8(0), uint8(2), root);
    }

    function _sign(bytes32 digest, uint32 leaf) internal pure returns (bytes memory) {
        uint8[67] memory digits;
        uint256 checksum = 0;
        for (uint256 i = 0; i < 32; i++) {
            uint8 b = uint8(digest[i]);
            digits[2 * i] = b >> 4;
            digits[2 * i + 1] = b & 0x0f;
            checksum += (15 - digits[2 * i]) + (15 - digits[2 * i + 1]);
        }
        digits[64] = uint8((checksum >> 8) & 0x0f);
        digits[65] = uint8((checksum >> 4) & 0x0f);
        digits[66] = uint8(checksum & 0x0f);
        bytes32[67] memory revealed;
        for (uint16 chain = 0; chain < 67; chain++) {
            revealed[chain] = _advance(_chainStart(leaf, chain), digits[chain]);
        }
        bytes32[] memory path = new bytes32[](2);
        if (leaf == 0) {
            path[0] = _leaf(1);
            path[1] = keccak256(abi.encodePacked("QBC_HBS_NODE_V0", _leaf(2), _leaf(3)));
        } else if (leaf == 1) {
            path[0] = _leaf(0);
            path[1] = keccak256(abi.encodePacked("QBC_HBS_NODE_V0", _leaf(2), _leaf(3)));
        } else if (leaf == 2) {
            path[0] = _leaf(3);
            path[1] = keccak256(abi.encodePacked("QBC_HBS_NODE_V0", _leaf(0), _leaf(1)));
        } else {
            path[0] = _leaf(2);
            path[1] = keccak256(abi.encodePacked("QBC_HBS_NODE_V0", _leaf(0), _leaf(1)));
        }
        return abi.encode(uint256(leaf), revealed, path);
    }

    function _deployVault() internal returns (QBCVault vault) {
        address[] memory guardians = new address[](1);
        guardians[0] = address(0x6001);
        vault = new QBCVault(
            address(verifier),
            verifier.algorithmId(),
            verifier.version(),
            KEY_ID,
            _publicKey(),
            guardians,
            1,
            1 days,
            2 days
        );
        vm.deal(address(vault), 10 ether);
    }

    function _withdrawIntent(QBCVault vault, uint256 nonce)
        internal
        view
        returns (QBCVault.Intent memory intent)
    {
        intent = QBCVault.Intent({
            chainId: block.chainid,
            vault: address(vault),
            action: QBCVault.Action.WithdrawNative,
            target: RECIPIENT,
            calldataHash: keccak256(""),
            token: address(0),
            amount: 1 ether,
            value: 1 ether,
            nonce: nonce,
            expiry: block.timestamp + 1 hours,
            algorithmId: verifier.algorithmId(),
            verifierVersion: verifier.version(),
            keyId: KEY_ID
        });
    }

    function test_VaultPersistsLeafIndexAndRejectsReuseAndOutOfOrder() public {
        QBCVault vault = _deployVault();
        assert(vault.remainingLeaves(KEY_ID) == 4);

        // Out-of-order: leaf 1 before leaf 0
        QBCVault.Intent memory intent = _withdrawIntent(vault, 0);
        bytes memory sigLeaf1 = _sign(vault.intentHash(intent), 1);
        vm.expectRevert(QBCVault.LeafIndexMismatch.selector);
        vault.executeIntent(intent, "", sigLeaf1);

        // Correct leaf 0 succeeds and advances state
        bytes memory sigLeaf0 = _sign(vault.intentHash(intent), 0);
        vault.executeIntent(intent, "", sigLeaf0);
        assert(RECIPIENT.balance == 1 ether);
        (,,,,,, uint256 nextLeaf, uint256 leafCount) = vault.rootKey(KEY_ID);
        assert(nextLeaf == 1 && leafCount == 4);
        assert(vault.remainingLeaves(KEY_ID) == 3);

        // Reuse: same leaf 0 signature on the next nonce intent
        QBCVault.Intent memory intent2 = _withdrawIntent(vault, 1);
        bytes memory sigReuse = _sign(vault.intentHash(intent2), 0);
        vm.expectRevert(QBCVault.LeafIndexMismatch.selector);
        vault.executeIntent(intent2, "", sigReuse);
    }

    function test_VaultRejectsExhaustedTree() public {
        QBCVault vault = _deployVault();
        for (uint32 leaf = 0; leaf < 4; leaf++) {
            QBCVault.Intent memory intent = _withdrawIntent(vault, leaf);
            vault.executeIntent(intent, "", _sign(vault.intentHash(intent), leaf));
        }
        assert(vault.remainingLeaves(KEY_ID) == 0);
        QBCVault.Intent memory intent = _withdrawIntent(vault, 4);
        bytes memory sig = _sign(vault.intentHash(intent), 0);
        vm.expectRevert(QBCVault.LeafExhausted.selector);
        vault.executeIntent(intent, "", sig);
    }

    function test_VaultLeafIndexRollsBackOnDispatchFailure() public {
        QBCVault vault = _deployVault();
        QBCVault.Intent memory intent = _withdrawIntent(vault, 0);
        intent.amount = 100 ether;
        intent.value = 100 ether;
        bytes memory sig = _sign(vault.intentHash(intent), 0);
        vm.expectRevert(QBCVault.TransferFailed.selector);
        vault.executeIntent(intent, "", sig);
        (,,,,,, uint256 nextLeaf,) = vault.rootKey(KEY_ID);
        assert(nextLeaf == 0);
        assert(vault.remainingLeaves(KEY_ID) == 4);
    }

    function test_VaultRejectsMalformedHbsPublicKey() public {
        address[] memory guardians = new address[](1);
        guardians[0] = address(0x6001);
        bytes32 alg = verifier.algorithmId();
        uint32 ver = verifier.version();
        vm.expectRevert(QBCVault.InvalidConfig.selector);
        new QBCVault(
            address(verifier),
            alg,
            ver,
            KEY_ID,
            bytes("not-a-valid-hbs-public-key"),
            guardians,
            1,
            1 days,
            2 days
        );
    }

    function test_RotateBeforeExhaustion() public {
        QBCVault vault = _deployVault();
        // Burn 3 of 4 leaves, then rotate with the last leaf.
        for (uint32 leaf = 0; leaf < 3; leaf++) {
            QBCVault.Intent memory spend = _withdrawIntent(vault, leaf);
            vault.executeIntent(spend, "", _sign(vault.intentHash(spend), leaf));
        }
        assert(vault.remainingLeaves(KEY_ID) == 1);
        bytes32 newKeyId = keccak256("hbs-root-2");
        bytes memory data = abi.encode(
            KEY_ID, newKeyId, _publicKey2(), verifier.algorithmId(), verifier.version()
        );
        QBCVault.Intent memory intent = QBCVault.Intent({
            chainId: block.chainid,
            vault: address(vault),
            action: QBCVault.Action.RotateRootKey,
            target: address(0),
            calldataHash: keccak256(data),
            token: address(0),
            amount: 0,
            value: 0,
            nonce: 3,
            expiry: block.timestamp + 1 hours,
            algorithmId: verifier.algorithmId(),
            verifierVersion: verifier.version(),
            keyId: KEY_ID
        });
        vault.executeIntent(intent, data, _sign(vault.intentHash(intent), 3));
        (,,, bool oldActive, bool oldRevoked,,,) = vault.rootKey(KEY_ID);
        (,,, bool newActive, bool newRevoked,, uint256 newNext, uint256 newCount) =
            vault.rootKey(newKeyId);
        assert(!oldActive && oldRevoked);
        assert(newActive && !newRevoked && newNext == 0 && newCount == 4);
    }

    function _publicKey2() internal pure returns (bytes memory) {
        // Different seed tree: reuse leaf derivation with a tweaked root by
        // committing to a distinct height-2 root value.
        bytes32 root = keccak256("hbs-root-2-tree");
        return abi.encode(uint8(0), uint8(2), root);
    }

    /// @notice executeIntent calldata byte-parity with the Python/Rust clients.
    function test_ExecuteIntentCalldataParityVector() public view {
        QBCVault.Intent memory intent = QBCVault.Intent({
            chainId: 97,
            vault: address(0x1111111111111111111111111111111111111111),
            action: QBCVault.Action.WithdrawNative,
            target: address(0x2222222222222222222222222222222222222222),
            calldataHash: keccak256(""),
            token: address(0),
            amount: 1 ether,
            value: 1 ether,
            nonce: 7,
            expiry: 1_900_000_000,
            algorithmId: bytes32(0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa),
            verifierVersion: 1,
            keyId: bytes32(0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb)
        });
        bytes memory signature =
            abi.encodePacked(keccak256(abi.encodePacked("MOCK_QBC_SIGNATURE_ONLY_FOR_TESTS", bytes("mock-public-key-1"), GOLDEN_DIGEST)));
        bytes memory payload = abi.encodeCall(QBCVault.executeIntent, (intent, bytes(""), signature));
        assert(payload.length == 580);
        assert(
            keccak256(payload)
                == bytes32(0x1cd1bc0489fe184eae6d408edb875567b5ad3f53fb28530506465ef4f105b61f)
        );
    }
}
