//! KCHAT: ML-DSA-87 support in the libcrux provider.
#![cfg(feature = "draft-ietf-mls-pq-ciphersuites")]

use openmls_libcrux_crypto::CryptoProvider;
use openmls_traits::{
    crypto::OpenMlsCrypto,
    types::{Ciphersuite, CryptoError, SignatureScheme},
};

const FULL_PQ: Ciphersuite = Ciphersuite::MLS_256_MLKEM1024_AES256GCM_SHA384_MLDSA87;

#[test]
fn full_pq_ciphersuite_is_supported() {
    let crypto = CryptoProvider::new().unwrap();

    assert!(crypto.supports(FULL_PQ).is_ok());
    assert!(crypto.supported_ciphersuites().contains(&FULL_PQ));
    assert!(crypto
        .supports(Ciphersuite::MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519)
        .is_ok());
}

#[test]
fn mldsa87_sign_and_verify_round_trip() {
    let crypto = CryptoProvider::new().unwrap();
    let (sk, pk) = crypto.signature_key_gen(SignatureScheme::MLDSA87).unwrap();
    assert_eq!(sk.len(), 32, "private key is the ML-DSA seed");

    let signature = crypto
        .sign(SignatureScheme::MLDSA87, b"kchat pq", &sk)
        .unwrap();
    crypto
        .verify_signature(SignatureScheme::MLDSA87, b"kchat pq", &pk, &signature)
        .unwrap();

    assert_eq!(
        crypto.verify_signature(SignatureScheme::MLDSA87, b"kchat pQ", &pk, &signature),
        Err(CryptoError::InvalidSignature)
    );
    let mut tampered = signature.clone();
    tampered[0] ^= 0x01;
    assert!(crypto
        .verify_signature(SignatureScheme::MLDSA87, b"kchat pq", &pk, &tampered)
        .is_err());
}

#[test]
fn mldsa87_rejects_malformed_inputs() {
    let crypto = CryptoProvider::new().unwrap();
    let (sk, pk) = crypto.signature_key_gen(SignatureScheme::MLDSA87).unwrap();
    let signature = crypto.sign(SignatureScheme::MLDSA87, b"m", &sk).unwrap();

    assert_eq!(
        crypto.sign(SignatureScheme::MLDSA87, b"m", &sk[..31]),
        Err(CryptoError::InvalidLength)
    );
    assert_eq!(
        crypto.verify_signature(SignatureScheme::MLDSA87, b"m", &pk[1..], &signature),
        Err(CryptoError::InvalidLength)
    );
    assert_eq!(
        crypto.verify_signature(
            SignatureScheme::MLDSA87,
            b"m",
            &pk,
            &signature[..signature.len() - 1]
        ),
        Err(CryptoError::InvalidLength)
    );
}

#[test]
fn mldsa87_key_generation_is_randomized() {
    let crypto = CryptoProvider::new().unwrap();
    let (sk1, pk1) = crypto.signature_key_gen(SignatureScheme::MLDSA87).unwrap();
    let (sk2, pk2) = crypto.signature_key_gen(SignatureScheme::MLDSA87).unwrap();

    assert_ne!(sk1, sk2);
    assert_ne!(pk1, pk2);
}
