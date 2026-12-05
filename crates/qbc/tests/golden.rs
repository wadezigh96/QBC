use qbc_client::{
    build_execute_intent_calldata, calldata_hash, keccak256, mock_sign, Action, Intent, U256,
};

fn golden_intent() -> Intent {
    Intent {
        chain_id: U256::from_u128(97),
        vault: [0x11; 20],
        action: Action::WithdrawNative,
        target: [0x22; 20],
        calldata_hash: calldata_hash(b""),
        token: [0; 20],
        amount: U256::from_u128(1_000_000_000_000_000_000),
        value: U256::from_u128(1_000_000_000_000_000_000),
        nonce: U256::from_u128(7),
        expiry: U256::from_u128(1_900_000_000),
        algorithm_id: [0xaa; 32],
        verifier_version: 1,
        key_id: [0xbb; 32],
    }
}

#[test]
fn keccak_known_vectors() {
    assert_eq!(
        keccak256(b""),
        [
            0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c, 0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7,
            0x03, 0xc0, 0xe5, 0x00, 0xb6, 0x53, 0xca, 0x82, 0x27, 0x3b, 0x7b, 0xfa, 0xd8, 0x04,
            0x5d, 0x85, 0xa4, 0x70
        ]
    );
}

#[test]
fn golden_digest() {
    assert_eq!(
        golden_intent().digest(),
        [
            0x0f, 0xb3, 0xa3, 0x8c, 0x5c, 0xf0, 0xcb, 0x42, 0xa3, 0x91, 0xdf, 0x04, 0x9d, 0x0d,
            0x71, 0x70, 0x0a, 0xe7, 0x1c, 0xa5, 0x05, 0x1c, 0x56, 0xbb, 0xcb, 0x68, 0xef, 0xef,
            0x22, 0x10, 0x1a, 0xe6
        ]
    );
}

#[test]
fn validation_and_payload() {
    let intent = golden_intent();
    assert!(intent.validate(Some(b"")).is_ok());
    assert!(intent.validate(Some(b"x")).is_err());
    let mut bad = intent.clone();
    bad.value = U256::from_u128(1);
    assert!(bad.validate(Some(b"")).is_err());

    let signature = mock_sign(b"mock-public-key-1", &intent.digest());
    let payload = build_execute_intent_calldata(&intent, b"", &signature).unwrap();
    assert_eq!(payload.len(), 4 + 15 * 32 + 32 + 32 + 32);
}

#[test]
fn hbs_sign_verify_and_state() {
    use qbc_client::{verify_hbs, QbcHbsKeyPair, QbcHbsSigner};
    let seed: [u8; 32] = core::array::from_fn(|i| i as u8);
    let identifier: [u8; 32] = core::array::from_fn(|i| 32 + i as u8);
    let keypair = QbcHbsKeyPair::from_seed_and_identifier(seed, identifier, 2).unwrap();
    assert_eq!(keypair.leaf_count(), 4);
    assert_eq!(
        keypair.root(),
        [
            0x65, 0xe2, 0xfa, 0x34, 0xf1, 0xa9, 0xff, 0xe7, 0xb4, 0x33, 0x4e, 0x34, 0x90, 0x57,
            0xb7, 0x2a, 0xd8, 0x8c, 0x12, 0xc6, 0x05, 0x2e, 0xe7, 0xcb, 0x4d, 0x8d, 0xfa, 0x20,
            0x70, 0xdf, 0x53, 0xe2
        ]
    );
    let public_key = keypair.public_key();
    // Full cross-language golden signature: same seed/identifier/height,
    // randomizer 0xa0..0xbf, digest keccak256("qbc-v2-golden-intent").
    // Identical bytes are asserted in Python and Solidity tests.
    let mut golden_signer =
        QbcHbsSigner::new(QbcHbsKeyPair::from_seed_and_identifier(seed, identifier, 2).unwrap());
    let randomizer: [u8; 32] = core::array::from_fn(|i| 160 + i as u8);
    let golden_signature = golden_signer
        .sign_next_with_randomizer(&keccak256(b"qbc-v2-golden-intent"), &randomizer)
        .unwrap();
    let golden_hex: String = golden_signature
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(golden_hex, "0000000000000000000000000000000000000000000000000000000000000000a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf2f54219b365f32fe02493425be464043589b74e35065353754e5135635b0515357e6b3e831e8a6172c2ba83d8ae73c8d2b6b39e51192cce37b3c90b3a49c715a1f4b8c3e49ae23a37f542d55b510ebae71ec7425000d91b90966611f1512cb0d4cc07d76451599f486db906877bbf1c2cd426ab92cc0e612b8bfcbdbfe73e95827ba37e6ab71a22c912e3496f074a9878bd43b782d4b75e628e5545376b20e588cefcbf6c67b73ff89714394488f67f60e5c56b325aa3896515b90a58be534af8e518bd1a4e84fe789b5e6cd5f406e8d57102e70ec78b6ce641d46b281c376a0d858f4014958eb4df55c4ed4b26f7d8ca4297ef474561bf7a880f9e35b6dc6d80ef279ea55a8b70c636cba7b317cb55e25f69497cc7865d9b9205fdb2986ca33300c7cca3446bbb53c63ba88d271054a5ab68ea75751c1147b26113ef829d71f3bb0464618322b84990c4d501ef29f8fc5bab8910d0476af396bf4b78483c72686c212250206f5d7836af52fbe00dd8cad7abadf042d3af4787331ef189c816beb54c76936f73ad06e27f7db735c9a21bf2b274f9068ba3423ba9c04f23a13415690142d8d1c19f2c9aff671d19ac17be3b0bb8a5812c5969e22b87feff2ed429b308c6864b2955da4524e150673fd767639e80766f6e5c5d3704b6dca3885f763a3a1ee99eaade3384e52e738985adebd46da145ea5826ee0f6cce392bc992fb9cc93da2109bbfe162794e54a79f30c18144a754273d3f0aa74097a7f957ddbe65c8643edc672b35ea4d76299ba34f1d97bd7ebd5efe186ede03ae96e84692d20d9090ac57d65e8d7a720596a6a59d5f04538bc79096ebffa3979baf0eab46b6f9ea14eaedbf16f3f13ad9cfcb6453bf12110dcfb316d04ab7b8a8be50fba120376354129cdb763d447d4ca23994f78f82a420ad54f5b91d30022806ba9e2f133e06850a134c188680aa1233be65c663acfe47386e06d3d2b21998a45439aaeba3c2e557b32b5a66d6cbbfcdc3a18d3d8bc7d211db9d568c7bc46bebc4825f3a436dbccb02dda06e064611c99eeff361524c8b43352481fb0157c058564edf1a5eccea862a698121278b88e8f7b0db4990134f3eceba5cc10ce286e2d2dfa903b75ba67cc42c57bfa18ddf12ff474cc36cee27ff9426d5ceaf420b8bb31da7aa1059a930df198b03dcb5476a95d1843b70107530cacd74c57a6f62f825254bda6727192c0967556fc6c8e23dea7e4adb6736bbda85f50e173cd2d7eb3df854a6f45eb937ac29e6d6c3a3b81045590812d5e88169bee407d18fdb1d9fceb2b19574b9eb35f64603ac9efdf9633a246a9f7ac04adcd06dcbe2b40b6dc53d76e4dc4044c6e49f79ce20ba70a93501ca20c8a36d85b945899cdfe2981285a5263d4ec1027321182e56cdd2cd49117bb9d62cde7397bccaa49b503efdfa3f964becda16ef1a58d9650f00b062f810cd4ca919e81eac7f89960aeb68863aabaebeb157eb6d9d39923222c8aadab38475bd64284e53d922e73954db626a7ed75c1c5c2e9e4212e3a19fd37a9581d62d6cde9e16666f5d086f0741604b68793a8712a3a194adc780c6de152104c2788823584f492267fac384db4a9cda5fbc4849e4adc7e898637e4f2ea4a77b55441b6001a936f74d94d962ed29ca8bb586041497d7ea5a5668cbde264356000dc4aefa158614bc373040bbc343d229b66c00f662a106ba859325bc0c99cd78f37ce414ba543cc83f65b536d489beb35ab8c7b40aeedabfa2a32048bad04bb37455041a64ced80b5077f51e35bd1fdb3a2599127eb623993131888f43d95e2281acd37c6c3d14b656c3d097d34989980aff88501d2d6f43523cb3927520263bac46bb5760c0902ad55eef39abb5840026090099923465ea30c795b6bc1ba27aad44d7a200faad856127fbf9198da4f13405d5bd84916c5940108d88fa7e667d427857c7662a660241863e10adeb8e0e07c986e371f3bbcb6242bb400bb05016a20f2e55abb597eb3c18eb93788e4c9a2290b276695dc7a8f7f1231c992aa2c98353c93799b4604149b3f5a6cef52c994e06a39cb24c2548669f3ad2e94049a633109fb59ca70f2460be9921b875ed2deaed4e18450847030e6b7a4f2a984c9425791f6552a86ae5b503b2bf52527026711fc58d083f47932ced35bc2022026d0bc66cd2b8aa206090d7c27378cb33c6e9d643be7c3b7c716ee27e9fe1c07e3c843f6f652949e77ff778e91dd0a66247d033a1aecefe2fb12400d9ac21845382b8645c24477a25ad511c27806c1167b82a39369554bd79e64840625aea154a3a08f43d7a44cc243a9c638ce278637b2a3f58555aea93484d474bcc83851f1f3bb956f662cd0dd3c1ee5c12bc0a33f627af0d3c93fcad03ade494f51061bec0d84a7ddaf58844d8e6463345a5addfdddce8d2528d26c3bb9554a55bf0487a1724d11d40d42b6db6f11418e5e48fdfe7c9a8bf28e862d6d814aeec1793dd2b95ab7b195757d005978fbfa1c936b5899177db4b38f48959e0770d717524f84a8d005814e944e38f5680cd71313bbd5ee203452dac0c8fc4ee17fd853dbdbc0a3d697f3637902be5343a88ba0bd65632211b284ab4d4bf412d5fe2cbbc272c1fc30ca0cf78266731a257bad5724ce0256d12fb49d5e3b13419adf128176f3adf782ff359f87f1a7702faca5f9b6ad5065f8107682e6113bacb2671414d5e82e58d77086c47e5430f8732d41454cc850e5135d9adf7ecd643b903bc02561e2789a6cbd09ef63f59147697cb2462c5fa253770e54fa980735a2235af4d4ea864aa7d7e2ad9f064e0caf48e30cf9fc4fa2ed346ac65bb5db50c3c3c22f22e9a9a9082598fba914e76aece0629978fabacac35bb252c0c8d2103abc025ed56a940661dea8d201f9ba521f04d95c7a829755b63e62f259a4596570747be74ab1d526b9cf389b6e7efc9e053d1e56fe74431ab1796c6592d4ad8c6c66f1f36596812a32e38b3a5c6718d40411888764d5cfeebbd653b96f0fc73a7a00000000000000000000000000000000000000000000000000000000000008c000000000000000000000000000000000000000000000000000000000000000021f64ba0fc677bd40766769c8293e986a4ee929497d4a4fe3a5f51c871680dd6985b5da5d51e10d7015a0a6e97ce77bc3b12153a4375d79102eefa52dc79ac8a2");
    let mut signer = QbcHbsSigner::new(keypair);
    let digest = golden_intent().digest();
    let signature = signer.sign_next(&digest).unwrap();
    assert_eq!(signer.next_leaf_index(), 1);
    assert!(verify_hbs(&public_key, &digest, &signature));
    assert!(!verify_hbs(
        &public_key,
        &keccak256(b"tampered"),
        &signature
    ));
    // v2 public key binds a key identifier into every chain step:
    // tampering with it breaks verification, and the old v0 96-byte
    // format is rejected rather than reinterpreted.
    assert_eq!(public_key.len(), 128);
    let mut tampered_key = public_key.clone();
    tampered_key[64] ^= 0xff;
    assert!(!verify_hbs(&tampered_key, &digest, &signature));
    assert!(!verify_hbs(&public_key[..96], &digest, &signature));
    for _ in 0..3 {
        signer.sign_next(&digest).unwrap();
    }
    assert!(signer.sign_next(&digest).is_err());
}
