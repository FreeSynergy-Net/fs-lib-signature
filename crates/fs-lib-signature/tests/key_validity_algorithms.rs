//! Pattern: Specification – one hostile test per rule. Rule 5: weak hashes and weak key algorithms.
//! Every key is generated here; no real private key is used or stored.

mod support;

use support::helpers::*;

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
