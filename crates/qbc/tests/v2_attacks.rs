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
