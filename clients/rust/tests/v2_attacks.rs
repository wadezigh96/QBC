use qbc_client::{
    keccak256, signature_randomizer, verify_hbs, PersistentSigner, QbcHbsKeyPair, QbcHbsSigner,
};
use std::fs;

fn seed() -> [u8; 32] {
    let mut seed = [0u8; 32];
    for (i, byte) in seed.iter_mut().enumerate() {
        *byte = i as u8;
    }
    seed
}

fn bytes_from(start: u8) -> [u8; 32] {
    let mut id = [0u8; 32];
    for (i, byte) in id.iter_mut().enumerate() {
        *byte = start + i as u8;
    }
    id
}

#[test]
fn same_seed_different_identifier_is_independent_key() {
    let digest = keccak256(b"qbc-v2-golden-intent");
    let first = QbcHbsKeyPair::from_seed_and_identifier(seed(), bytes_from(32), 2).unwrap();
    let second = QbcHbsKeyPair::from_seed_and_identifier(seed(), bytes_from(64), 2).unwrap();
    assert_ne!(first.root(), second.root());
    let first_public_key = first.public_key();
    let second_public_key = second.public_key();
    let mut signer = QbcHbsSigner::new(first);
    let signature = signer
        .sign_next_with_randomizer(&digest, &bytes_from(160))
        .unwrap();
    assert!(verify_hbs(&first_public_key, &digest, &signature));
    assert!(!verify_hbs(&second_public_key, &digest, &signature));
    assert_eq!(signature_randomizer(&signature), Some(bytes_from(160)));
}

#[test]
fn transplant_and_randomizer_tamper_fail() {
    let digest = keccak256(b"qbc-v2-golden-intent");
    let keypair = QbcHbsKeyPair::from_seed_and_identifier(seed(), bytes_from(32), 2).unwrap();
    let public_key = keypair.public_key();
    let mut signer = QbcHbsSigner::new(keypair);
    let signature = signer
        .sign_next_with_randomizer(&digest, &bytes_from(160))
        .unwrap();

    let mut tampered_randomizer = signature.clone();
    tampered_randomizer[32] ^= 1;
    assert!(!verify_hbs(&public_key, &digest, &tampered_randomizer));

    let mut transplanted = signature.clone();
    transplanted[64..96].copy_from_slice(&signature[96..128]);
    transplanted[96..128].copy_from_slice(&signature[64..96]);
    assert!(!verify_hbs(&public_key, &digest, &transplanted));

    let other = keccak256(b"a different intent");
    assert!(!verify_hbs(&public_key, &other, &signature));
}

#[test]
fn persistent_load_without_high_water_mark_fails() {
    let dir = std::env::temp_dir().join(format!("qbc-v2-rollback-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("state.txt");
    let digest = keccak256(b"qbc-v2-golden-intent");
    let mut signer = PersistentSigner::create(&path, seed(), bytes_from(32), 2).unwrap();
    signer
        .sign_next_with_randomizer(&digest, &bytes_from(160))
        .unwrap();
    fs::remove_file(dir.join("state.txt.hwm")).unwrap();
    assert!(PersistentSigner::load(&path).is_err());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn external_vault_mark_prevents_restored_backup_leaf_reuse() {
    let dir = std::env::temp_dir().join(format!("qbc-v2-external-mark-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("state.txt");
    let hwm_path = dir.join("state.txt.hwm");
    let digest = keccak256(b"qbc-v2-golden-intent");
    let mut signer = PersistentSigner::create(&path, seed(), bytes_from(32), 2).unwrap();
    let public_key = signer.public_key();
    let stale_state = fs::read(&path).unwrap();
    let stale_hwm = fs::read(&hwm_path).unwrap();

    // Leaves 0 and 1 are revealed; the vault mark is therefore 2.
    signer
        .sign_next_with_randomizer(&digest, &bytes_from(160))
        .unwrap();
    signer
        .sign_next_with_randomizer(&digest, &bytes_from(192))
        .unwrap();

    // Restoring both old files together rolls local state back to leaf 0.
    fs::write(&path, stale_state).unwrap();
    fs::write(&hwm_path, stale_hwm).unwrap();
    let (mut restored, _) = PersistentSigner::load(&path).unwrap();
    assert_eq!(restored.next_leaf_index(), 0);

    // The correct external vault mark forces skip-ahead before signing.
    let (leaf, signature) = restored
        .sign_next_with_randomizer_and_external_mark(&digest, &bytes_from(160), 2)
        .unwrap();
    assert_eq!(leaf, 2);
    assert!(verify_hbs(&public_key, &digest, &signature));
    let (reloaded, _) = PersistentSigner::load(&path).unwrap();
    assert_eq!(reloaded.next_leaf_index(), 3);

    // A lower external mark never moves local state backward.
    let outcome = restored.apply_external_mark(1).unwrap();
    assert_eq!(outcome.previous_next_leaf_index, 3);
    assert_eq!(outcome.external_next_leaf_index, 1);
    assert_eq!(outcome.applied_next_leaf_index, 3);
    let (leaf, _) = restored
        .sign_next_with_randomizer(&digest, &bytes_from(192))
        .unwrap();
    assert_eq!(leaf, 3);

    // An exhausted external mark fails closed and releases no signature.
    let error = restored
        .sign_next_with_randomizer_and_external_mark(&digest, &bytes_from(160), 4)
        .unwrap_err();
    assert!(error.to_string().contains("external mark"));
    assert_eq!(restored.next_leaf_index(), 4);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn external_mark_skip_ahead_is_persisted_before_signing() {
    let dir = std::env::temp_dir().join(format!("qbc-v2-external-skip-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("state.txt");
    let mut signer = PersistentSigner::create(&path, seed(), bytes_from(32), 2).unwrap();
    let outcome = signer.apply_external_mark(3).unwrap();
    assert_eq!(outcome.applied_next_leaf_index, 3);
    let (reloaded, _) = PersistentSigner::load(&path).unwrap();
    assert_eq!(reloaded.next_leaf_index(), 3);
    assert!(signer.apply_external_mark(4).is_err());
    assert_eq!(signer.next_leaf_index(), 3);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn deterministic_malformed_inputs_are_rejected() {
    // Differential fuzz seed shared with Python and Solidity tests:
    // LCG state 0x12345678, multiplier 1664525, increment 1013904223.
    let digest = keccak256(b"qbc-v2-golden-intent");
    let keypair = QbcHbsKeyPair::from_seed_and_identifier(seed(), bytes_from(32), 2).unwrap();
    let public_key = keypair.public_key();
    let mut signer = QbcHbsSigner::new(keypair);
    let signature = signer
        .sign_next_with_randomizer(&digest, &bytes_from(160))
        .unwrap();
    assert!(verify_hbs(&public_key, &digest, &signature));

    // Explicit boundary and non-canonical encodings.
    let mut bad_leaf = signature.clone();
    bad_leaf[31] = 4;
    assert!(!verify_hbs(&public_key, &digest, &bad_leaf));
    let mut huge_leaf = signature.clone();
    huge_leaf[0] = 0x80;
    assert!(!verify_hbs(&public_key, &digest, &huge_leaf));
    let mut bad_offset = signature.clone();
    bad_offset[69 * 32 + 31] ^= 1;
    assert!(!verify_hbs(&public_key, &digest, &bad_offset));
    let mut bad_path_length = signature.clone();
    bad_path_length[70 * 32 + 31] = 3;
    assert!(!verify_hbs(&public_key, &digest, &bad_path_length));
    assert!(!verify_hbs(
        &public_key,
        &digest,
        &signature[..signature.len() - 1]
    ));
    let mut extended = signature.clone();
    extended.push(0);
    assert!(!verify_hbs(&public_key, &digest, &extended));
    for height in [0u8, 1, 3, 17, 255] {
        let mut bad_key = public_key.clone();
        bad_key[63] = height;
        assert!(!verify_hbs(&bad_key, &digest, &signature));
    }
    assert!(!verify_hbs(&public_key[..127], &digest, &signature));
    let mut extended_key = public_key.clone();
    extended_key.push(0);
    assert!(!verify_hbs(&extended_key, &digest, &signature));

    // 32 seeded single-byte signature mutations, identical sequence in
    // the Python and Solidity differential tests.
    let mut state: u32 = 0x1234_5678;
    for _ in 0..32 {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        let position = (state as usize) % signature.len();
        let mask = (1 + ((state >> 16) % 255)) as u8;
        let mut mutated = signature.clone();
        mutated[position] ^= mask;
        assert!(!verify_hbs(&public_key, &digest, &mutated));
    }
    // 32 seeded single-byte public-key mutations.
    for _ in 0..32 {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        let position = (state as usize) % public_key.len();
        let mask = (1 + ((state >> 16) % 255)) as u8;
        let mut mutated = public_key.clone();
        mutated[position] ^= mask;
        assert!(!verify_hbs(&mutated, &digest, &signature));
    }
}
