//! Pattern: Specification – one hostile test per rule. Rule 6: the outcome tells the reasons apart; revocation of the whole key; the real release signature.
//! Every key is generated here; no real private key is used or stored.

mod support;

use support::helpers::*;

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
