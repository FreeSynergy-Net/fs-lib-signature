//! Pattern: Specification – one hostile test per rule of the key-validity check (CHANGELOG 0.2.0).
//! Every key is generated here; no real private key is used or stored.
#![allow(clippy::too_many_arguments)]

use std::fmt::Write;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fs_lib_signature::{KeyError, PgpVerifier, Refusal, SignatureOutcome, SignaturePolicy};
use pgp::composed::{
    ArmorOptions, DetachedSignature, KeyType, SecretKeyParamsBuilder, SignedSecretKey,
    SubkeyParamsBuilder,
};
use pgp::crypto::hash::HashAlgorithm;
use pgp::packet::{KeyFlags, Signature, SignatureConfig, SignatureType, Subpacket, SubpacketData};
use pgp::types::{
    Duration as PgpDuration, KeyDetails, KeyVersion, Password, SigningKey, Timestamp,
};

/// The "now" of all tests: 2026-12-07.
const NOW: u32 = 1_796_610_000;
const DAY: u32 = 86_400;

fn at(secs: u32) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(u64::from(secs))
}

fn hex_fp(k: &SignedSecretKey) -> String {
    k.fingerprint()
        .as_bytes()
        .iter()
        .fold(String::new(), |mut s, b| {
            let _ = write!(s, "{b:02X}");
            s
        })
}

/// A V6 key: Ed25519 primary (certify + sign) created at `created` and one Ed25519 signing subkey.
fn key_with_subkey(created: u32) -> SignedSecretKey {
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

fn sp(data: SubpacketData) -> Subpacket {
    Subpacket::regular(data).unwrap()
}

fn loaded(key: &SignedSecretKey) -> Result<PgpVerifier, KeyError> {
    let armored = key
        .to_public_key()
        .to_armored_string(ArmorOptions::default())
        .unwrap();
    PgpVerifier::from_armored(&[&armored])
}

/// A detached signature with full control: type, hash, creation time, optional own expiry.
fn sign(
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

fn sign_binary(signer: &impl SigningKey, created: u32, data: &[u8]) -> Vec<u8> {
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
fn rebind(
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

fn sign_flag() -> KeyFlags {
    let mut f = KeyFlags::default();
    f.set_sign(true);
    f
}

fn refused(fp: &SignedSecretKey, reason: Refusal) -> SignatureOutcome {
    SignatureOutcome::Refused {
        fingerprint: Some(hex_fp(fp)),
        reason,
    }
}

fn sub_signer(key: &SignedSecretKey) -> &pgp::packet::SecretSubkey {
    &key.secret_subkeys[0].key
}

#[test]
fn positive_primary_key_with_sign_flag_is_valid() {
    let key = key_with_subkey(NOW - 10 * DAY);
    let v = loaded(&key).unwrap();
    let out = v.verify_at(
        b"p",
        Some(&sign_binary(&key.primary_key, NOW - DAY, b"p")),
        at(NOW),
    );
    assert_eq!(
        out,
        SignatureOutcome::Valid {
            fingerprint: hex_fp(&key)
        }
    );
    assert!(SignaturePolicy::with_fingerprint(&hex_fp(&key)).is_satisfied_by(&out));
}

#[test]
fn positive_signing_subkey_is_valid_and_names_the_primary_fingerprint() {
    let key = key_with_subkey(NOW - 10 * DAY);
    let v = loaded(&key).unwrap();
    let out = v.verify_at(
        b"p",
        Some(&sign_binary(sub_signer(&key), NOW - DAY, b"p")),
        at(NOW),
    );
    assert_eq!(
        out,
        SignatureOutcome::Valid {
            fingerprint: hex_fp(&key)
        }
    );
}

#[test]
fn rule3_signature_by_a_revoked_subkey_is_refused() {
    let key = key_with_subkey(NOW - 10 * DAY);
    let mut public = key.to_public_key();
    let primary = key.primary_key.public_key().clone();
    let mut config = SignatureConfig::v6(
        rand::thread_rng(),
        SignatureType::SubkeyRevocation,
        key.primary_key.algorithm(),
        HashAlgorithm::Sha512,
    )
    .unwrap();
    config.hashed_subpackets = vec![
        sp(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
            NOW - 5 * DAY,
        ))),
        sp(SubpacketData::IssuerFingerprint(primary.fingerprint())),
    ];
    let rev = config
        .sign_subkey_binding(
            &key.primary_key,
            &primary,
            &Password::empty(),
            key.secret_subkeys[0].key.public_key(),
        )
        .unwrap();
    public.public_subkeys[0].signatures.push(rev);
    let armored = public.to_armored_string(ArmorOptions::default()).unwrap();
    let v = PgpVerifier::from_armored(&[&armored]).unwrap();
    // signed one day AFTER the revocation, and also before it: both refused ("whenever the revocation was made")
    for t in [NOW - DAY, NOW - 8 * DAY] {
        let out = v.verify_at(b"p", Some(&sign_binary(sub_signer(&key), t, b"p")), at(NOW));
        assert_eq!(out, refused(&key, Refusal::Revoked));
    }
}

#[test]
fn rule2_signature_by_an_encryption_only_subkey_is_refused() {
    let mut key = key_with_subkey(NOW - 10 * DAY);
    let mut flags = KeyFlags::default();
    flags.set_encrypt_comms(true);
    rebind(
        &mut key,
        &flags,
        None,
        false,
        HashAlgorithm::Sha512,
        NOW - 10 * DAY,
    );
    let v = loaded(&key).unwrap();
    let out = v.verify_at(
        b"p",
        Some(&sign_binary(sub_signer(&key), NOW - DAY, b"p")),
        at(NOW),
    );
    assert_eq!(out, refused(&key, Refusal::NotASigningKey));
}

#[test]
fn rule2_subkey_without_flags_at_all_is_refused_fail_closed() {
    let mut key = key_with_subkey(NOW - 10 * DAY);
    rebind(
        &mut key,
        &KeyFlags::default(),
        None,
        false,
        HashAlgorithm::Sha512,
        NOW - 10 * DAY,
    );
    let v = loaded(&key).unwrap();
    let out = v.verify_at(
        b"p",
        Some(&sign_binary(sub_signer(&key), NOW - DAY, b"p")),
        at(NOW),
    );
    assert_eq!(out, refused(&key, Refusal::NotASigningKey));
}

#[test]
fn rule2_signing_subkey_without_back_signature_never_gets_into_the_key_set() {
    // rPGP's `verify_bindings` demands the back signature; `from_armored` runs it, so the key is unreadable.
    // The rule `MaySignData` checks the back signature again as a second line.
    let mut key = key_with_subkey(NOW - 10 * DAY);
    rebind(
        &mut key,
        &sign_flag(),
        None,
        false,
        HashAlgorithm::Sha512,
        NOW - 10 * DAY,
    );
    assert_eq!(loaded(&key).unwrap_err(), KeyError::Unreadable);
}

#[test]
fn rule2_primary_key_without_sign_flag_is_refused() {
    let key = SecretKeyParamsBuilder::default()
        .version(KeyVersion::V6)
        .key_type(KeyType::Ed25519)
        .can_certify(true)
        .created_at(Timestamp::from_secs(NOW - 10 * DAY))
        .primary_user_id("<certify-only@test>".into())
        .build()
        .unwrap()
        .generate(rand::thread_rng())
        .unwrap();
    let v = loaded(&key).unwrap();
    let out = v.verify_at(
        b"p",
        Some(&sign_binary(&key.primary_key, NOW - DAY, b"p")),
        at(NOW),
    );
    assert_eq!(out, refused(&key, Refusal::NotASigningKey));
}

#[test]
fn rule4_signature_made_after_the_subkey_expired_is_refused() {
    let mut key = key_with_subkey(NOW - 10 * DAY);
    rebind(
        &mut key,
        &sign_flag(),
        Some(DAY),
        true,
        HashAlgorithm::Sha512,
        NOW - 10 * DAY,
    );
    let v = loaded(&key).unwrap();
    let late = v.verify_at(
        b"p",
        Some(&sign_binary(sub_signer(&key), NOW - 5 * DAY, b"p")),
        at(NOW),
    );
    assert_eq!(late, refused(&key, Refusal::KeyExpired));
    // judged at the time of SIGNING: made while the key was valid, it still counts after the key expired
    let early = v.verify_at(
        b"p",
        Some(&sign_binary(sub_signer(&key), NOW - 10 * DAY + 3600, b"p")),
        at(NOW),
    );
    assert_eq!(
        early,
        SignatureOutcome::Valid {
            fingerprint: hex_fp(&key)
        }
    );
}

#[test]
fn rule4_signature_made_before_the_key_existed_is_refused() {
    let key = key_with_subkey(NOW - DAY);
    let v = loaded(&key).unwrap();
    let out = v.verify_at(
        b"p",
        Some(&sign_binary(&key.primary_key, NOW - 3 * DAY, b"p")),
        at(NOW),
    );
    assert_eq!(out, refused(&key, Refusal::BadTime));
}

#[test]
fn rule4_signature_more_than_24_hours_in_the_future_is_refused() {
    let key = key_with_subkey(NOW - 10 * DAY);
    let v = loaded(&key).unwrap();
    let far = v.verify_at(
        b"p",
        Some(&sign_binary(&key.primary_key, NOW + DAY + 60, b"p")),
        at(NOW),
    );
    assert_eq!(far, refused(&key, Refusal::BadTime));
    let near = v.verify_at(
        b"p",
        Some(&sign_binary(&key.primary_key, NOW + DAY - 60, b"p")),
        at(NOW),
    );
    assert_eq!(
        near,
        SignatureOutcome::Valid {
            fingerprint: hex_fp(&key)
        }
    );
}

#[test]
fn rule4_expired_signature_is_refused() {
    let key = key_with_subkey(NOW - 10 * DAY);
    let v = loaded(&key).unwrap();
    let sig = sign(
        &key.primary_key,
        SignatureType::Binary,
        HashAlgorithm::Sha512,
        NOW - 2 * DAY,
        Some(DAY),
        b"p",
    );
    assert_eq!(
        v.verify_at(b"p", Some(&sig), at(NOW)),
        refused(&key, Refusal::SignatureExpired)
    );
    assert_eq!(
        v.verify_at(b"p", Some(&sig), at(NOW - 2 * DAY + 60)),
        SignatureOutcome::Valid {
            fingerprint: hex_fp(&key)
        }
    );
}

#[test]
fn rule4_signature_without_creation_time_is_refused() {
    let key = key_with_subkey(NOW - 10 * DAY);
    let v = loaded(&key).unwrap();
    let mut config = SignatureConfig::v6(
        rand::thread_rng(),
        SignatureType::Binary,
        key.primary_key.algorithm(),
        HashAlgorithm::Sha512,
    )
    .unwrap();
    config.hashed_subpackets = vec![sp(SubpacketData::IssuerFingerprint(
        key.primary_key.fingerprint(),
    ))];
    let sig = config
        .sign(&key.primary_key, &Password::empty(), &b"p"[..])
        .unwrap();
    let armored = DetachedSignature::new(sig)
        .to_armored_bytes(ArmorOptions::default())
        .unwrap();
    assert_eq!(
        v.verify_at(b"p", Some(&armored), at(NOW)),
        refused(&key, Refusal::BadTime)
    );
}

#[test]
fn rule5_sha1_data_signature_is_refused() {
    // Ed25519 and v6 refuse SHA-1 at signing time inside rPGP, so the key is v4 RSA 2048 here.
    let key = rsa_key();
    let v = loaded(&key).unwrap();
    let ok = sign(
        &key.primary_key,
        SignatureType::Binary,
        HashAlgorithm::Sha256,
        NOW - DAY,
        None,
        b"p",
    );
    assert_eq!(
        v.verify_at(b"p", Some(&ok), at(NOW)),
        SignatureOutcome::Valid {
            fingerprint: hex_fp(&key)
        }
    );
    let weak = sign(
        &key.primary_key,
        SignatureType::Binary,
        HashAlgorithm::Sha1,
        NOW - DAY,
        None,
        b"p",
    );
    assert_eq!(
        v.verify_at(b"p", Some(&weak), at(NOW)),
        refused(&key, Refusal::WeakAlgorithm)
    );
}

fn rsa_key() -> SignedSecretKey {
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

#[test]
fn rule5_subkey_binding_with_sha256_is_accepted() {
    // A binding hashed with SHA-1 is not constructible with rPGP here (Ed25519 and v6 refuse SHA-1 when signing);
    // that branch of the rule is covered by the data-signature case only. This proves a good binding is not refused.
    let mut key = key_with_subkey(NOW - 10 * DAY);
    rebind(
        &mut key,
        &sign_flag(),
        None,
        true,
        HashAlgorithm::Sha256,
        NOW - 10 * DAY,
    );
    let v = loaded(&key).unwrap();
    let out = v.verify_at(
        b"p",
        Some(&sign_binary(sub_signer(&key), NOW - DAY, b"p")),
        at(NOW),
    );
    assert_eq!(
        out,
        SignatureOutcome::Valid {
            fingerprint: hex_fp(&key)
        }
    );
}

#[test]
fn rule5_dsa_key_is_refused() {
    let key = SecretKeyParamsBuilder::default()
        .version(KeyVersion::V4)
        .key_type(KeyType::Dsa(pgp::composed::DsaKeySize::B2048))
        .can_certify(true)
        .can_sign(true)
        .created_at(Timestamp::from_secs(NOW - 10 * DAY))
        .primary_user_id("<dsa@test>".into())
        .build()
        .unwrap()
        .generate(rand::thread_rng())
        .unwrap();
    let v = loaded(&key).unwrap();
    let sig = sign(
        &key.primary_key,
        SignatureType::Binary,
        HashAlgorithm::Sha256,
        NOW - DAY,
        None,
        b"p",
    );
    assert_eq!(
        v.verify_at(b"p", Some(&sig), at(NOW)),
        refused(&key, Refusal::WeakAlgorithm)
    );
}

#[test]
fn rule5_rsa_2048_is_accepted() {
    let key = rsa_key();
    let v = loaded(&key).unwrap();
    let sig = sign(
        &key.primary_key,
        SignatureType::Binary,
        HashAlgorithm::Sha256,
        NOW - DAY,
        None,
        b"p",
    );
    assert_eq!(
        v.verify_at(b"p", Some(&sig), at(NOW)),
        SignatureOutcome::Valid {
            fingerprint: hex_fp(&key)
        }
    );
}

#[test]
fn rule1_text_mode_signature_is_refused() {
    let key = key_with_subkey(NOW - 10 * DAY);
    let v = loaded(&key).unwrap();
    let sig = sign(
        &key.primary_key,
        SignatureType::Text,
        HashAlgorithm::Sha512,
        NOW - DAY,
        None,
        b"p",
    );
    assert_eq!(
        v.verify_at(b"p", Some(&sig), at(NOW)),
        SignatureOutcome::Refused {
            fingerprint: None,
            reason: Refusal::WrongSignatureType
        }
    );
}

#[test]
fn rule1_certification_type_signature_is_refused() {
    let key = key_with_subkey(NOW - 10 * DAY);
    let v = loaded(&key).unwrap();
    // a real certification signature (the key's own, type 0x13) in place of a document signature
    let cert = key.details.users[0].signatures[0].clone();
    let sig = DetachedSignature::new(cert)
        .to_armored_bytes(ArmorOptions::default())
        .unwrap();
    let sig = sig.as_slice();
    assert_eq!(
        v.verify_at(b"p", Some(sig), at(NOW)),
        SignatureOutcome::Refused {
            fingerprint: None,
            reason: Refusal::WrongSignatureType
        }
    );
}

#[test]
fn outcome_tells_unknown_key_from_bad_signature_and_names_the_issuer() {
    let (trusted, other) = (
        key_with_subkey(NOW - 10 * DAY),
        key_with_subkey(NOW - 10 * DAY),
    );
    let v = loaded(&trusted).unwrap();
    let out = v.verify_at(
        b"p",
        Some(&sign_binary(&other.primary_key, NOW - DAY, b"p")),
        at(NOW),
    );
    assert_eq!(
        out,
        SignatureOutcome::UnknownKey {
            issuer: hex_fp(&other)
        }
    );
    let changed = v.verify_at(
        b"q",
        Some(&sign_binary(&trusted.primary_key, NOW - DAY, b"p")),
        at(NOW),
    );
    assert_eq!(changed, SignatureOutcome::Invalid);
}

#[test]
fn no_refusal_satisfies_the_policy() {
    let key = key_with_subkey(NOW - 10 * DAY);
    let v = loaded(&key).unwrap();
    let policy = SignaturePolicy::with_fingerprint(&hex_fp(&key));
    let text = sign(
        &key.primary_key,
        SignatureType::Text,
        HashAlgorithm::Sha512,
        NOW - DAY,
        None,
        b"p",
    );
    for out in [
        v.verify_at(b"p", Some(&text), at(NOW)),
        v.verify_at(
            b"p",
            Some(&sign_binary(&key.primary_key, NOW + 3 * DAY, b"p")),
            at(NOW),
        ),
    ] {
        assert!(matches!(out, SignatureOutcome::Refused { .. }));
        assert!(!policy.is_satisfied_by(&out));
    }
}

#[test]
fn revocation_of_the_whole_key_by_a_foreign_key_does_not_load() {
    // A "revocation" that the key itself did not make must not even count as a revocation: the set refuses
    // to load it (`Unreadable`), so it can never make a key more trusted. The real revocation stays `Revoked`.
    let (trusted, foreign) = (
        key_with_subkey(NOW - 10 * DAY),
        key_with_subkey(NOW - 10 * DAY),
    );
    let mut public = trusted.to_public_key();
    let mut config = SignatureConfig::v6(
        rand::thread_rng(),
        SignatureType::KeyRevocation,
        foreign.primary_key.algorithm(),
        HashAlgorithm::Sha512,
    )
    .unwrap();
    config.hashed_subpackets = vec![
        sp(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
            NOW - DAY,
        ))),
        sp(SubpacketData::IssuerFingerprint(
            foreign.primary_key.fingerprint(),
        )),
    ];
    let rev: Signature = config
        .sign_key(
            &foreign.primary_key,
            &Password::empty(),
            trusted.primary_key.public_key(),
        )
        .unwrap();
    public.details.revocation_signatures.push(rev);
    let armored = public.to_armored_string(ArmorOptions::default()).unwrap();
    assert_eq!(
        PgpVerifier::from_armored(&[&armored]).unwrap_err(),
        KeyError::Unreadable
    );
}

#[test]
fn revocation_of_the_whole_key_by_itself_is_refused_as_revoked() {
    let key = key_with_subkey(NOW - 10 * DAY);
    let mut public = key.to_public_key();
    let mut config = SignatureConfig::v6(
        rand::thread_rng(),
        SignatureType::KeyRevocation,
        key.primary_key.algorithm(),
        HashAlgorithm::Sha512,
    )
    .unwrap();
    config.hashed_subpackets = vec![
        sp(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
            NOW - DAY,
        ))),
        sp(SubpacketData::IssuerFingerprint(
            key.primary_key.fingerprint(),
        )),
    ];
    let rev = config
        .sign_key(
            &key.primary_key,
            &Password::empty(),
            key.primary_key.public_key(),
        )
        .unwrap();
    public.details.revocation_signatures.push(rev);
    let armored = public.to_armored_string(ArmorOptions::default()).unwrap();
    assert_eq!(
        PgpVerifier::from_armored(&[&armored]).unwrap_err(),
        KeyError::Revoked
    );
}

#[test]
fn real_release_signature_passes_every_rule_with_the_built_in_key() {
    let data = include_bytes!("fixtures/release-sample.txt");
    let sig = include_bytes!("fixtures/release-sample.txt.asc");
    let v = PgpVerifier::builtin();
    let valid = SignatureOutcome::Valid {
        fingerprint: fs_lib_signature::TRUSTED_FINGERPRINT.into(),
    };
    // signed 2026-11-16 by the signing subkey; the subkey expires 2027-11-07
    assert_eq!(v.verify_at(data, Some(sig), at(NOW)), valid);
    // judged at signing time: still good when the key is long expired
    assert_eq!(v.verify_at(data, Some(sig), at(NOW + 5 * 365 * DAY)), valid);
    // a clock far in the past makes the signature a future one
    assert_eq!(
        v.verify_at(data, Some(sig), at(1_790_000_000)),
        SignatureOutcome::Refused {
            fingerprint: Some(fs_lib_signature::TRUSTED_FINGERPRINT.into()),
            reason: Refusal::BadTime
        }
    );
}
