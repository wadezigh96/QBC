import unittest

from qbc_client import (
    Action,
    Intent,
    build_execute_intent_calldata,
    calldata_hash,
    keccak256,
    mock_sign,
)

ZERO_ADDRESS = "0x" + "00" * 20
GOLDEN_DIGEST = bytes.fromhex(
    "0fb3a38c5cf0cb42a391df049d0d71700ae71ca5051c56bbcb68efef22101ae6"
)


def golden_intent() -> Intent:
    return Intent(
        chain_id=97,
        vault="0x1111111111111111111111111111111111111111",
        action=Action.WITHDRAW_NATIVE,
        target="0x2222222222222222222222222222222222222222",
        calldata_hash=calldata_hash(b""),
        token=ZERO_ADDRESS,
        amount=10**18,
        value=10**18,
        nonce=7,
        expiry=1_900_000_000,
        algorithm_id=bytes.fromhex("aa" * 32),
        verifier_version=1,
        key_id=bytes.fromhex("bb" * 32),
    )


class KeccakTests(unittest.TestCase):
    def test_known_vectors(self):
        self.assertEqual(
            keccak256(b"").hex(),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
        )
        self.assertEqual(
            keccak256(b"abc").hex(),
            "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45",
        )


class IntentTests(unittest.TestCase):
    def test_golden_digest(self):
        self.assertEqual(golden_intent().digest(), GOLDEN_DIGEST)

    def test_action_values_match_solidity_enum(self):
        self.assertEqual(
            [action.value for action in Action],
            list(range(11)),
        )
        self.assertEqual(Action.CANCEL_POLICY, 10)

    def test_validation_rejects_bad_withdraw_native(self):
        intent = golden_intent()
        bad = Intent(**{**intent.__dict__, "value": 1})
        with self.assertRaises(ValueError):
            bad.validate(b"")

    def test_validation_rejects_calldata_mismatch(self):
        with self.assertRaises(ValueError):
            golden_intent().validate(b"not-empty")

    def test_mock_signer_matches_mock_verifier_formula(self):
        digest = golden_intent().digest()
        expected = keccak256(
            b"MOCK_QBC_SIGNATURE_ONLY_FOR_TESTS" + b"mock-public-key-1" + digest
        )
        self.assertEqual(mock_sign(b"mock-public-key-1", digest), expected)

    def test_execute_intent_calldata_shape(self):
        intent = golden_intent()
        signature = mock_sign(b"mock-public-key-1", intent.digest())
        payload = build_execute_intent_calldata(intent, b"", signature)
        selector = keccak256(
            b"executeIntent((uint256,address,uint8,address,bytes32,address,"
            b"uint256,uint256,uint256,uint256,bytes32,uint32,bytes32),bytes,bytes)"
        )[:4]
        self.assertEqual(payload[:4], selector)
        # selector + 15 head words + empty-bytes tail + signature tail
        self.assertEqual(len(payload), 4 + 15 * 32 + 32 + 32 + 32)


if __name__ == "__main__":
    unittest.main()


class QBCHBSTests(unittest.TestCase):
    def test_hbs_sign_verify_and_state(self):
        from qbc_client import QBCHBSKeyPair, QBCHBSSigner, verify_hbs

        keypair = QBCHBSKeyPair.from_seed_and_identifier(
            bytes(range(32)), bytes(range(32, 64)), height=2
        )
        self.assertEqual(keypair.leaf_count, 4)
        self.assertEqual(
            keypair.root.hex(),
            "65e2fa34f1a9ffe7b4334e349057b72ad88c12c6052ee7cb4d8dfa2070df53e2",
        )
        signer = QBCHBSSigner(keypair)
        digest = golden_intent().digest()
        signature = signer.sign_next(digest)
        self.assertEqual(signer.next_leaf_index, 1)
        self.assertTrue(verify_hbs(keypair.public_key(), digest, signature))
        self.assertFalse(verify_hbs(keypair.public_key(), keccak256(b"tampered"), signature))
        for _ in range(3):
            signer.sign_next(digest)
        with self.assertRaises(ValueError):
            signer.sign_next(digest)

    def test_hbs_v2_public_key_binds_key_identifier(self):
        from qbc_client import QBCHBSKeyPair, QBCHBSSigner, verify_hbs

        keypair = QBCHBSKeyPair.from_seed_and_identifier(
            bytes(range(32)), bytes(range(32, 64)), height=2
        )
        public_key = keypair.public_key()
        # v2 public key: (uint8 version=2, uint8 height,
        # bytes32 key_identifier, bytes32 root), ABI-encoded.
        self.assertEqual(len(public_key), 128)
        self.assertEqual(int.from_bytes(public_key[0:32], "big"), 2)
        self.assertEqual(int.from_bytes(public_key[32:64], "big"), 2)
        self.assertEqual(public_key[64:96], keypair.key_identifier)
        self.assertEqual(public_key[96:128], keypair.root)

        digest = golden_intent().digest()
        signature = QBCHBSSigner(keypair).sign_next(digest)
        self.assertTrue(verify_hbs(public_key, digest, signature))

        # The chain steps bind the key identifier: swapping in another
        # key's identifier must break verification even with the same root.
        other = QBCHBSKeyPair.from_seed_and_identifier(
            bytes(range(32)), bytes(range(64, 96)), height=2
        )
        tampered = public_key[:64] + other.key_identifier + public_key[96:]
        self.assertFalse(verify_hbs(tampered, digest, signature))

        # The old v0 96-byte public key format is rejected, not reinterpreted.
        old_format = (0).to_bytes(32, "big") + (2).to_bytes(32, "big") + keypair.root
        self.assertFalse(verify_hbs(old_format, digest, signature))
