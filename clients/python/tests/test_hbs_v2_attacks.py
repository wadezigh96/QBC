import os
import tempfile
import unittest

from qbc_client.hbs import (
    QBCHBSKeyPair,
    QBCHBSPersistentSigner,
    QBCHBSSigner,
    keccak256,
    signature_randomizer,
    verify_hbs,
)

SEED = bytes(range(32))
IDENTIFIER = bytes(range(32, 64))
OTHER_IDENTIFIER = bytes(range(64, 96))
RANDOMIZER = bytes(range(160, 192))
DIGEST = keccak256(b"qbc-v2-golden-intent")
GOLDEN_SIGNATURE_HEX = (
    "0000000000000000000000000000000000000000000000000000000000000000a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf2f54219b365f32fe02493425be464043589b74e35065353754e5135635b0515357e6b3e831e8a6172c2ba83d8ae73c8d2b6b39e51192cce37b3c90b3a49c715a1f4b8c3e49ae23a37f542d55b510ebae71ec7425000d91b90966611f1512cb0d4cc07d76451599f486db906877bbf1c2cd426ab92cc0e612b8bfcbdbfe73e95827ba37e6ab71a22c912e3496f074a9878bd43b782d4b75e628e5545376b20e588cefcbf6c67b73ff89714394488f67f60e5c56b325aa3896515b90a58be534af8e518bd1a4e84fe789b5e6cd5f406e8d57102e70ec78b6ce641d46b281c376a0d858f4014958eb4df55c4ed4b26f7d8ca4297ef474561bf7a880f9e35b6dc6d80ef279ea55a8b70c636cba7b317cb55e25f69497cc7865d9b9205fdb2986ca33300c7cca3446bbb53c63ba88d271054a5ab68ea75751c1147b26113ef829d71f3bb0464618322b84990c4d501ef29f8fc5bab8910d0476af396bf4b78483c72686c212250206f5d7836af52fbe00dd8cad7abadf042d3af4787331ef189c816beb54c76936f73ad06e27f7db735c9a21bf2b274f9068ba3423ba9c04f23a13415690142d8d1c19f2c9aff671d19ac17be3b0bb8a5812c5969e22b87feff2ed429b308c6864b2955da4524e150673fd767639e80766f6e5c5d3704b6dca3885f763a3a1ee99eaade3384e52e738985adebd46da145ea5826ee0f6cce392bc992fb9cc93da2109bbfe162794e54a79f30c18144a754273d3f0aa74097a7f957ddbe65c8643edc672b35ea4d76299ba34f1d97bd7ebd5efe186ede03ae96e84692d20d9090ac57d65e8d7a720596a6a59d5f04538bc79096ebffa3979baf0eab46b6f9ea14eaedbf16f3f13ad9cfcb6453bf12110dcfb316d04ab7b8a8be50fba120376354129cdb763d447d4ca23994f78f82a420ad54f5b91d30022806ba9e2f133e06850a134c188680aa1233be65c663acfe47386e06d3d2b21998a45439aaeba3c2e557b32b5a66d6cbbfcdc3a18d3d8bc7d211db9d568c7bc46bebc4825f3a436dbccb02dda06e064611c99eeff361524c8b43352481fb0157c058564edf1a5eccea862a698121278b88e8f7b0db4990134f3eceba5cc10ce286e2d2dfa903b75ba67cc42c57bfa18ddf12ff474cc36cee27ff9426d5ceaf420b8bb31da7aa1059a930df198b03dcb5476a95d1843b70107530cacd74c57a6f62f825254bda6727192c0967556fc6c8e23dea7e4adb6736bbda85f50e173cd2d7eb3df854a6f45eb937ac29e6d6c3a3b81045590812d5e88169bee407d18fdb1d9fceb2b19574b9eb35f64603ac9efdf9633a246a9f7ac04adcd06dcbe2b40b6dc53d76e4dc4044c6e49f79ce20ba70a93501ca20c8a36d85b945899cdfe2981285a5263d4ec1027321182e56cdd2cd49117bb9d62cde7397bccaa49b503efdfa3f964becda16ef1a58d9650f00b062f810cd4ca919e81eac7f89960aeb68863aabaebeb157eb6d9d39923222c8aadab38475bd64284e53d922e73954db626a7ed75c1c5c2e9e4212e3a19fd37a9581d62d6cde9e16666f5d086f0741604b68793a8712a3a194adc780c6de152104c2788823584f492267fac384db4a9cda5fbc4849e4adc7e898637e4f2ea4a77b55441b6001a936f74d94d962ed29ca8bb586041497d7ea5a5668cbde264356000dc4aefa158614bc373040bbc343d229b66c00f662a106ba859325bc0c99cd78f37ce414ba543cc83f65b536d489beb35ab8c7b40aeedabfa2a32048bad04bb37455041a64ced80b5077f51e35bd1fdb3a2599127eb623993131888f43d95e2281acd37c6c3d14b656c3d097d34989980aff88501d2d6f43523cb3927520263bac46bb5760c0902ad55eef39abb5840026090099923465ea30c795b6bc1ba27aad44d7a200faad856127fbf9198da4f13405d5bd84916c5940108d88fa7e667d427857c7662a660241863e10adeb8e0e07c986e371f3bbcb6242bb400bb05016a20f2e55abb597eb3c18eb93788e4c9a2290b276695dc7a8f7f1231c992aa2c98353c93799b4604149b3f5a6cef52c994e06a39cb24c2548669f3ad2e94049a633109fb59ca70f2460be9921b875ed2deaed4e18450847030e6b7a4f2a984c9425791f6552a86ae5b503b2bf52527026711fc58d083f47932ced35bc2022026d0bc66cd2b8aa206090d7c27378cb33c6e9d643be7c3b7c716ee27e9fe1c07e3c843f6f652949e77ff778e91dd0a66247d033a1aecefe2fb12400d9ac21845382b8645c24477a25ad511c27806c1167b82a39369554bd79e64840625aea154a3a08f43d7a44cc243a9c638ce278637b2a3f58555aea93484d474bcc83851f1f3bb956f662cd0dd3c1ee5c12bc0a33f627af0d3c93fcad03ade494f51061bec0d84a7ddaf58844d8e6463345a5addfdddce8d2528d26c3bb9554a55bf0487a1724d11d40d42b6db6f11418e5e48fdfe7c9a8bf28e862d6d814aeec1793dd2b95ab7b195757d005978fbfa1c936b5899177db4b38f48959e0770d717524f84a8d005814e944e38f5680cd71313bbd5ee203452dac0c8fc4ee17fd853dbdbc0a3d697f3637902be5343a88ba0bd65632211b284ab4d4bf412d5fe2cbbc272c1fc30ca0cf78266731a257bad5724ce0256d12fb49d5e3b13419adf128176f3adf782ff359f87f1a7702faca5f9b6ad5065f8107682e6113bacb2671414d5e82e58d77086c47e5430f8732d41454cc850e5135d9adf7ecd643b903bc02561e2789a6cbd09ef63f59147697cb2462c5fa253770e54fa980735a2235af4d4ea864aa7d7e2ad9f064e0caf48e30cf9fc4fa2ed346ac65bb5db50c3c3c22f22e9a9a9082598fba914e76aece0629978fabacac35bb252c0c8d2103abc025ed56a940661dea8d201f9ba521f04d95c7a829755b63e62f259a4596570747be74ab1d526b9cf389b6e7efc9e053d1e56fe74431ab1796c6592d4ad8c6c66f1f36596812a32e38b3a5c6718d40411888764d5cfeebbd653b96f0fc73a7a00000000000000000000000000000000000000000000000000000000000008c000000000000000000000000000000000000000000000000000000000000000021f64ba0fc677bd40766769c8293e986a4ee929497d4a4fe3a5f51c871680dd6985b5da5d51e10d7015a0a6e97ce77bc3b12153a4375d79102eefa52dc79ac8a2"
)


class V2AttackTests(unittest.TestCase):
    def test_same_seed_different_identifier_is_independent_key(self):
        first = QBCHBSKeyPair.from_seed_and_identifier(SEED, IDENTIFIER, 2)
        second = QBCHBSKeyPair.from_seed_and_identifier(SEED, OTHER_IDENTIFIER, 2)
        self.assertNotEqual(first.root, second.root)
        signature = QBCHBSSigner(first).sign_next_with_randomizer(DIGEST, RANDOMIZER)
        self.assertTrue(verify_hbs(first.public_key(), DIGEST, signature))
        self.assertFalse(verify_hbs(second.public_key(), DIGEST, signature))

    def test_randomizer_is_carried_and_tamper_fails(self):
        keypair = QBCHBSKeyPair.from_seed_and_identifier(SEED, IDENTIFIER, 2)
        signature = QBCHBSSigner(keypair).sign_next_with_randomizer(DIGEST, RANDOMIZER)
        self.assertEqual(signature_randomizer(signature), RANDOMIZER)
        tampered = bytearray(signature)
        tampered[32] ^= 1
        self.assertFalse(verify_hbs(keypair.public_key(), DIGEST, bytes(tampered)))

    def test_transplanted_revealed_value_fails(self):
        keypair = QBCHBSKeyPair.from_seed_and_identifier(SEED, IDENTIFIER, 2)
        signature = bytearray(
            QBCHBSSigner(keypair).sign_next_with_randomizer(DIGEST, RANDOMIZER)
        )
        # Swap revealed chain 0 and chain 1 values: cross-chain transplant.
        first = bytes(signature[64:96])
        signature[64:96] = signature[96:128]
        signature[96:128] = first
        self.assertFalse(verify_hbs(keypair.public_key(), DIGEST, bytes(signature)))

    def test_forward_only_checksum_forgery_fails(self):
        # Real forward-only attack: grind the randomizer for a target
        # digest to dominate as many revealed digits as possible, advance
        # every chain that can be advanced, keep the rest, and verify.
        # The checksum argument says full dominance is impossible for a
        # different message hash, so verification must fail.
        from qbc_client.hbs import _advance, _digits, _message_hash, encode_signature

        keypair = QBCHBSKeyPair.from_seed_and_identifier(SEED, IDENTIFIER, 2)
        signature = QBCHBSSigner(keypair).sign_next_with_randomizer(DIGEST, RANDOMIZER)
        revealed = [signature[(2 + i) * 32:(3 + i) * 32] for i in range(67)]
        path = [signature[-64:-32], signature[-32:]]
        honest_digits = _digits(_message_hash(IDENTIFIER, 2, 0, RANDOMIZER, DIGEST))
        target = keccak256(b"a different intent")
        best = None
        for trial in range(3000):
            candidate_randomizer = trial.to_bytes(32, "big")
            candidate_digits = _digits(
                _message_hash(IDENTIFIER, 2, 0, candidate_randomizer, target)
            )
            dominated = sum(
                1 for a, b in zip(candidate_digits, honest_digits) if a >= b
            )
            if best is None or dominated > best[0]:
                best = (dominated, candidate_randomizer, candidate_digits)
        dominated, forged_randomizer, forged_digits = best
        self.assertLess(dominated, 67)
        forged_revealed = [
            _advance(
                IDENTIFIER, 2, 0, chain, revealed[chain],
                honest_digits[chain],
                max(0, forged_digits[chain] - honest_digits[chain]),
            )
            for chain in range(67)
        ]
        forged = encode_signature(0, forged_randomizer, forged_revealed, path)
        self.assertFalse(verify_hbs(keypair.public_key(), target, forged))
        # Verbatim reuse for a different digest also fails.
        self.assertFalse(verify_hbs(keypair.public_key(), target, signature))

    def test_golden_signature_matches_cross_language_vector(self):
        keypair = QBCHBSKeyPair.from_seed_and_identifier(SEED, IDENTIFIER, 2)
        signature = QBCHBSSigner(keypair).sign_next_with_randomizer(DIGEST, RANDOMIZER)
        self.assertEqual(signature.hex(), GOLDEN_SIGNATURE_HEX)

    def test_same_digest_two_leaves_different_randomizers(self):
        keypair = QBCHBSKeyPair.from_seed_and_identifier(SEED, IDENTIFIER, 2)
        signer = QBCHBSSigner(keypair)
        first = signer.sign_next_with_randomizer(DIGEST, RANDOMIZER)
        second = signer.sign_next_with_randomizer(DIGEST, bytes(range(192, 224)))
        self.assertNotEqual(first, second)
        self.assertTrue(verify_hbs(keypair.public_key(), DIGEST, first))
        self.assertTrue(verify_hbs(keypair.public_key(), DIGEST, second))

    def test_step_transplant_and_v1_shaped_signature_fail(self):
        from qbc_client.hbs import _advance, _digits, _message_hash

        keypair = QBCHBSKeyPair.from_seed_and_identifier(SEED, IDENTIFIER, 2)
        signature = bytearray(
            QBCHBSSigner(keypair).sign_next_with_randomizer(DIGEST, RANDOMIZER)
        )
        digits = _digits(_message_hash(IDENTIFIER, 2, 0, RANDOMIZER, DIGEST))
        chain = next(i for i, d in enumerate(digits) if d < 15)
        advanced = _advance(
            IDENTIFIER, 2, 0, chain,
            bytes(signature[(2 + chain) * 32:(3 + chain) * 32]),
            digits[chain], 1,
        )
        signature[(2 + chain) * 32:(3 + chain) * 32] = advanced
        self.assertFalse(verify_hbs(keypair.public_key(), DIGEST, bytes(signature)))
        # v1-shaped signature (no randomizer word) is rejected.
        v1_shaped = bytes(signature[:32]) + bytes(signature[64:])
        self.assertFalse(verify_hbs(keypair.public_key(), DIGEST, v1_shaped))

    def test_v1_public_key_version_rejected(self):
        keypair = QBCHBSKeyPair.from_seed_and_identifier(SEED, IDENTIFIER, 2)
        signature = QBCHBSSigner(keypair).sign_next_with_randomizer(DIGEST, RANDOMIZER)
        public_key = bytearray(keypair.public_key())
        public_key[31] = 1
        self.assertFalse(verify_hbs(bytes(public_key), DIGEST, signature))

    def test_persistent_signer_refuses_load_without_high_water_mark(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "state.txt")
            signer = QBCHBSPersistentSigner.create(path, SEED, IDENTIFIER, 2)
            signer.sign_next_with_randomizer(DIGEST, RANDOMIZER)
            os.remove(path + ".hwm")
            with self.assertRaises(ValueError):
                QBCHBSPersistentSigner.load(path)

    def test_persistent_signer_restart_continues_at_next_leaf(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "state.txt")
            signer = QBCHBSPersistentSigner.create(path, SEED, IDENTIFIER, 2)
            signer.sign_next_with_randomizer(DIGEST, RANDOMIZER)
            reloaded = QBCHBSPersistentSigner.load(path)
            self.assertEqual(reloaded.next_leaf_index, 1)
            leaf, signature = reloaded.sign_next_with_randomizer(DIGEST, RANDOMIZER)
            self.assertEqual(leaf, 1)
            self.assertTrue(verify_hbs(reloaded.public_key(), DIGEST, signature))

    def test_persistent_rollback_and_corruption_and_overwrite(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "state.txt")
            signer = QBCHBSPersistentSigner.create(path, SEED, IDENTIFIER, 2)
            with self.assertRaises(ValueError):
                QBCHBSPersistentSigner.create(path, SEED, IDENTIFIER, 2)
            with open(path, encoding="utf-8") as handle:
                stale = handle.read()
            signer.sign_next_with_randomizer(DIGEST, RANDOMIZER)
            signer.sign_next_with_randomizer(DIGEST, RANDOMIZER)
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(stale)
            with self.assertRaises(ValueError):
                QBCHBSPersistentSigner.load(path)

    def test_persistent_seed_tamper_caught_by_root_recompute(self):
        from qbc_client.hbs import _checksum

        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "state.txt")
            QBCHBSPersistentSigner.create(path, SEED, IDENTIFIER, 2)
            with open(path, encoding="utf-8") as handle:
                text = handle.read()
            # Swap the seed and repair the unkeyed checksum; root
            # recomputation must still catch it.
            lines = [
                line for line in text.splitlines()
                if not line.startswith("checksum=")
            ]
            lines = [
                "seed=" + bytes([0xFF] * 32).hex()
                if line.startswith("seed=") else line
                for line in lines
            ]
            canonical = "\n".join(lines) + "\n"
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(canonical + f"checksum={_checksum(canonical).hex()}\n")
            with self.assertRaises(ValueError):
                QBCHBSPersistentSigner.load(path)

    def test_invalid_digest_does_not_burn_leaf(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "state.txt")
            signer = QBCHBSPersistentSigner.create(path, SEED, IDENTIFIER, 2)
            with self.assertRaises(ValueError):
                signer.sign_next_with_randomizer(b"short", RANDOMIZER)
            self.assertEqual(signer.next_leaf_index, 0)
            self.assertEqual(QBCHBSPersistentSigner.load(path).next_leaf_index, 0)

    def test_external_vault_mark_prevents_restored_backup_leaf_reuse(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "state.txt")
            signer = QBCHBSPersistentSigner.create(path, SEED, IDENTIFIER, 2)
            public_key = signer.public_key()
            with open(path, "rb") as handle:
                stale_state = handle.read()
            with open(path + ".hwm", "rb") as handle:
                stale_hwm = handle.read()
            signer.sign_next_with_randomizer(DIGEST, RANDOMIZER)
            signer.sign_next_with_randomizer(DIGEST, bytes(range(192, 224)))
            with open(path, "wb") as handle:
                handle.write(stale_state)
            with open(path + ".hwm", "wb") as handle:
                handle.write(stale_hwm)
            restored = QBCHBSPersistentSigner.load(path)
            self.assertEqual(restored.next_leaf_index, 0)
            leaf, signature = restored.sign_next_with_randomizer(
                DIGEST, RANDOMIZER, external_next_leaf_index=2
            )
            self.assertEqual(leaf, 2)
            self.assertTrue(verify_hbs(public_key, DIGEST, signature))
            self.assertEqual(QBCHBSPersistentSigner.load(path).next_leaf_index, 3)
            self.assertEqual(restored.apply_external_mark(1), 3)
            leaf, _ = restored.sign_next_with_randomizer(
                DIGEST, bytes(range(192, 224))
            )
            self.assertEqual(leaf, 3)
            with self.assertRaisesRegex(ValueError, "external mark"):
                restored.sign_next_with_randomizer(
                    DIGEST, RANDOMIZER, external_next_leaf_index=4
                )
            self.assertEqual(restored.next_leaf_index, 4)

    def test_external_mark_skip_ahead_is_persisted_before_signing(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "state.txt")
            signer = QBCHBSPersistentSigner.create(path, SEED, IDENTIFIER, 2)
            self.assertEqual(signer.apply_external_mark(3), 3)
            self.assertEqual(QBCHBSPersistentSigner.load(path).next_leaf_index, 3)
            with self.assertRaisesRegex(ValueError, "external mark"):
                signer.apply_external_mark(4)
            self.assertEqual(signer.next_leaf_index, 3)
            with self.assertRaises(ValueError):
                signer.apply_external_mark(-1)
            with self.assertRaises(ValueError):
                signer.apply_external_mark(True)

    def test_deterministic_malformed_inputs_are_rejected(self):
        # Differential fuzz seed shared with Rust and Solidity tests:
        # LCG state 0x12345678, multiplier 1664525, increment 1013904223.
        keypair = QBCHBSKeyPair.from_seed_and_identifier(SEED, IDENTIFIER, 2)
        public_key = keypair.public_key()
        signature = QBCHBSSigner(keypair).sign_next_with_randomizer(
            DIGEST, RANDOMIZER
        )
        self.assertTrue(verify_hbs(public_key, DIGEST, signature))

        def mutated(data, position, value=None, mask=None):
            out = bytearray(data)
            if mask is not None:
                out[position] ^= mask
            else:
                out[position] = value
            return bytes(out)

        self.assertFalse(verify_hbs(public_key, DIGEST, mutated(signature, 31, 4)))
        self.assertFalse(verify_hbs(public_key, DIGEST, mutated(signature, 0, 0x80)))
        self.assertFalse(
            verify_hbs(public_key, DIGEST, mutated(signature, 69 * 32 + 31, mask=1))
        )
        self.assertFalse(
            verify_hbs(public_key, DIGEST, mutated(signature, 70 * 32 + 31, 3))
        )
        self.assertFalse(verify_hbs(public_key, DIGEST, signature[:-1]))
        self.assertFalse(verify_hbs(public_key, DIGEST, signature + b"\x00"))
        for height in (0, 1, 3, 17, 255):
            self.assertFalse(
                verify_hbs(mutated(public_key, 63, height), DIGEST, signature)
            )
        self.assertFalse(verify_hbs(public_key[:127], DIGEST, signature))
        self.assertFalse(verify_hbs(public_key + b"\x00", DIGEST, signature))

        state = 0x12345678
        for _ in range(32):
            state = (state * 1664525 + 1013904223) & 0xFFFFFFFF
            position = state % len(signature)
            mask = 1 + ((state >> 16) % 255)
            self.assertFalse(
                verify_hbs(
                    public_key, DIGEST, mutated(signature, position, mask=mask)
                )
            )
        for _ in range(32):
            state = (state * 1664525 + 1013904223) & 0xFFFFFFFF
            position = state % len(public_key)
            mask = 1 + ((state >> 16) % 255)
            self.assertFalse(
                verify_hbs(
                    mutated(public_key, position, mask=mask), DIGEST, signature
                )
            )

    def test_state_file_format_is_exact(self):
        from qbc_client.hbs import _checksum

        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "state.txt")
            QBCHBSPersistentSigner.create(path, SEED, IDENTIFIER, 2)
            with open(path, encoding="utf-8") as handle:
                text = handle.read()
            canonical = (
                "QBC_HBS_STATE_V3\n"
                f"seed={SEED.hex()}\n"
                f"key_identifier={IDENTIFIER.hex()}\n"
                "height=2\n"
                "next_leaf_index=0\n"
                "generation=1\n"
                "root=65e2fa34f1a9ffe7b4334e349057b72ad88c12c6052ee7cb4d8dfa2070df53e2\n"
            )
            self.assertEqual(
                text, canonical + f"checksum={_checksum(canonical).hex()}\n"
            )


if __name__ == "__main__":
    unittest.main()
