//! Pattern: Specification – which self-signature of a key counts (the newest valid one).

use ::pgp::composed::{SignedPublicKey, SignedPublicSubKey};
use ::pgp::packet::{Signature, SignatureType};
use ::pgp::types::Tag;

/// Newest valid direct-key signature or user-id self-certification of the primary key (its key flags and expiry).
pub(crate) fn newest_self_signature(primary: &SignedPublicKey) -> Option<&Signature> {
    let direct = primary.details.direct_signatures.iter().filter(|s| {
        s.typ() == Some(SignatureType::Key) && s.verify_key(&primary.primary_key).is_ok()
    });
    let users = primary.details.users.iter().flat_map(|u| {
        u.signatures.iter().filter(|s| {
            s.is_certification()
                && s.typ() != Some(SignatureType::CertRevocation)
                && s.verify_certification(&primary.primary_key, Tag::UserId, &u.id)
                    .is_ok()
        })
    });
    // Same creation second: the direct-key signature wins (RFC 9580 puts the key flags of a v6 key there).
    direct
        .chain(users)
        .max_by_key(|s| (s.created(), s.typ() == Some(SignatureType::Key)))
}

/// Newest valid binding signature of a subkey.
pub(crate) fn newest_binding<'a>(
    primary: &SignedPublicKey,
    sub: &'a SignedPublicSubKey,
) -> Option<&'a Signature> {
    sub.signatures
        .iter()
        .filter(|s| {
            s.typ() == Some(SignatureType::SubkeyBinding)
                && s.verify_subkey_binding(&primary.primary_key, &sub.key)
                    .is_ok()
        })
        .max_by_key(|s| s.created())
}
