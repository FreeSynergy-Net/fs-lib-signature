//! Pattern: Specification – one hostile test per rule. Rules 1 to 3: signature type, which key may sign, revocation of a subkey.
//! Every key is generated here; no real private key is used or stored.

mod support;

use support::helpers::*;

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
