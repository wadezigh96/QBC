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
    let keypair = QbcHbsKeyPair::from_seed(seed, 2).unwrap();
    assert_eq!(keypair.leaf_count(), 4);
    assert_eq!(
        keypair.root(),
        [
            0x1b, 0x1b, 0x0e, 0x3a, 0xfb, 0x60, 0x70, 0x3c, 0x16, 0xa1, 0x6d, 0xc6, 0xef, 0xa9,
            0x39, 0xa3, 0xb3, 0x6b, 0x8c, 0xf9, 0x4c, 0x55, 0x38, 0xdc, 0xc2, 0x82, 0xbb, 0x8e,
            0x75, 0xa7, 0x2c, 0x38
        ]
    );
    let public_key = keypair.public_key();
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
    // v1 public key binds a key identifier into every chain step:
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
