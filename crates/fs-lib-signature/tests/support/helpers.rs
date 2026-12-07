//! Pattern: Test support – builders for generated keys and hand-made signatures.
#![allow(dead_code, unused_imports, clippy::too_many_arguments)] // each test file uses only a part of the shared helpers and re-exports

pub use std::fmt::Write;
pub use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub use fs_lib_signature::{KeyError, PgpVerifier, Refusal, SignatureOutcome, SignaturePolicy};
pub use pgp::composed::{
    ArmorOptions, DetachedSignature, KeyType, SecretKeyParamsBuilder, SignedSecretKey,
    SubkeyParamsBuilder,
};
pub use pgp::crypto::hash::HashAlgorithm;
pub use pgp::packet::{
    KeyFlags, Signature, SignatureConfig, SignatureType, Subpacket, SubpacketData,
};
pub use pgp::types::{
    Duration as PgpDuration, KeyDetails, KeyVersion, Password, SigningKey, Timestamp,
};

/// The "now" of all tests: 2026-12-07.
pub const NOW: u32 = 1_796_610_000;
pub const DAY: u32 = 86_400;

pub fn at(secs: u32) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(u64::from(secs))
}

pub fn hex_fp(k: &SignedSecretKey) -> String {
    k.fingerprint()
        .as_bytes()
        .iter()
        .fold(String::new(), |mut s, b| {
            let _ = write!(s, "{b:02X}");
            s
        })
}

/// A V6 key: Ed25519 primary (certify + sign) created at `created` and one Ed25519 signing subkey.
pub fn key_with_subkey(created: u32) -> SignedSecretKey {
    SecretKeyParamsBuilder::default()
        .version(KeyVersion::V6)
        .key_type(KeyType::Ed25519)
        .can_certify(true)
        .can_sign(true)
        .created_at(Timestamp::from_secs(created))
        .primary_user_id("<release@test>".into())
        .subkeys(vec![
            SubkeyParamsBuilder::default()
                .version(KeyVersion::V6)
                .key_type(KeyType::Ed25519)
                .can_sign(true)
                .created_at(Timestamp::from_secs(created))
                .build()
                .unwrap(),
        ])
        .build()
        .unwrap()
        .generate(rand::thread_rng())
        .unwrap()
}

pub fn sp(data: SubpacketData) -> Subpacket {
    Subpacket::regular(data).unwrap()
}

pub fn loaded(key: &SignedSecretKey) -> Result<PgpVerifier, KeyError> {
    let armored = key
        .to_public_key()
        .to_armored_string(ArmorOptions::default())
        .unwrap();
    PgpVerifier::from_armored(&[&armored])
}

/// A detached signature with full control: type, hash, creation time, optional own expiry.
pub fn sign(
    signer: &impl SigningKey,
    typ: SignatureType,
    hash: HashAlgorithm,
    created: u32,
    expires_after: Option<u32>,
    data: &[u8],
) -> Vec<u8> {
    let mut config = match signer.version() {
        KeyVersion::V4 => SignatureConfig::v4(typ, signer.algorithm(), hash),
        _ => SignatureConfig::v6(rand::thread_rng(), typ, signer.algorithm(), hash).unwrap(),
    };
    config.hashed_subpackets = vec![
        sp(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
            created,
        ))),
        sp(SubpacketData::IssuerFingerprint(signer.fingerprint())),
    ];
    if let Some(s) = expires_after {
        config
            .hashed_subpackets
            .push(sp(SubpacketData::SignatureExpirationTime(
                PgpDuration::from_secs(s),
            )));
    }
    let sig = config.sign(signer, &Password::empty(), data).unwrap();
    DetachedSignature::new(sig)
        .to_armored_bytes(ArmorOptions::default())
        .unwrap()
}

pub fn sign_binary(signer: &impl SigningKey, created: u32, data: &[u8]) -> Vec<u8> {
    sign(
        signer,
        SignatureType::Binary,
        HashAlgorithm::Sha512,
        created,
        None,
        data,
    )
}

/// New subkey binding for subkey 0: flags, optional expiry, with or without the back signature.
pub fn rebind(
    key: &mut SignedSecretKey,
    flags: &KeyFlags,
    expires_after: Option<u32>,
    back: bool,
    hash: HashAlgorithm,
    created: u32,
) {
    let old = key.secret_subkeys[0].signatures[0].clone();
    let primary = key.primary_key.public_key().clone();
    let sub = key.secret_subkeys[0].key.public_key().clone();
    let mut config = SignatureConfig::v6(
        rand::thread_rng(),
        SignatureType::SubkeyBinding,
        key.primary_key.algorithm(),
        hash,
    )
    .unwrap();
    config.hashed_subpackets = vec![
        sp(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
            created,
        ))),
        sp(SubpacketData::IssuerFingerprint(primary.fingerprint())),
        sp(SubpacketData::KeyFlags(flags.clone())),
    ];
    if let Some(s) = expires_after {
        config
            .hashed_subpackets
            .push(sp(SubpacketData::KeyExpirationTime(
                PgpDuration::from_secs(s),
            )));
    }
    if back {
        let b = old.embedded_signature().unwrap().clone();
        config
            .hashed_subpackets
            .push(sp(SubpacketData::EmbeddedSignature(Box::new(b))));
    }
    let sig = config
        .sign_subkey_binding(&key.primary_key, &primary, &Password::empty(), &sub)
        .unwrap();
    key.secret_subkeys[0].signatures = vec![sig];
}

pub fn sign_flag() -> KeyFlags {
    let mut f = KeyFlags::default();
    f.set_sign(true);
    f
}

pub fn refused(fp: &SignedSecretKey, reason: Refusal) -> SignatureOutcome {
    SignatureOutcome::Refused {
        fingerprint: Some(hex_fp(fp)),
        reason,
    }
}

pub fn sub_signer(key: &SignedSecretKey) -> &pgp::packet::SecretSubkey {
    &key.secret_subkeys[0].key
}

pub fn rsa_key() -> SignedSecretKey {
    SecretKeyParamsBuilder::default()
        .version(KeyVersion::V4)
        .key_type(KeyType::Rsa(2048))
        .can_certify(true)
        .can_sign(true)
        .created_at(Timestamp::from_secs(NOW - 10 * DAY))
        .primary_user_id("<rsa@test>".into())
        .build()
        .unwrap()
        .generate(rand::thread_rng())
        .unwrap()
}
