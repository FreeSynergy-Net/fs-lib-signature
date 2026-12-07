//! Pattern: Iterator over the key components (primary key, then subkeys) plus the issuer lookups on them.

use std::fmt::Write;
use std::io::Cursor;

use ::pgp::composed::{SignedPublicKey, SignedPublicSubKey};
use ::pgp::packet::Signature;
use ::pgp::types::KeyDetails;

/// The key components that can verify a signature: `None` is the primary key, `Some` one subkey.
pub(crate) fn components(
    key: &SignedPublicKey,
) -> impl Iterator<Item = Option<&SignedPublicSubKey>> {
    std::iter::once(None).chain(key.public_subkeys.iter().map(Some))
}

pub(crate) fn verifies(
    sig: &Signature,
    key: &SignedPublicKey,
    sub: Option<&SignedPublicSubKey>,
    data: &[u8],
) -> bool {
    match sub {
        None => sig.verify(&key.primary_key, Cursor::new(data)).is_ok(),
        Some(s) => sig.verify(s, Cursor::new(data)).is_ok(),
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02X}");
        s
    })
}

/// The issuer a signature names: its fingerprint, else its key id.
pub(crate) fn named_issuer(sig: &Signature) -> Option<String> {
    sig.issuer_fingerprint()
        .first()
        .map(|f| hex(f.as_bytes()))
        .or_else(|| sig.issuer_key_id().first().map(|k| hex(k.as_ref())))
}

pub(crate) fn names_a_key_of(sig: &Signature, key: &SignedPublicKey) -> bool {
    let (fps, ids) = (sig.issuer_fingerprint(), sig.issuer_key_id());
    components(key).any(|sub| {
        let (fp, id) = sub.map_or_else(
            || (key.fingerprint(), key.legacy_key_id()),
            |s| (s.fingerprint(), s.legacy_key_id()),
        );
        fps.contains(&&fp) || ids.contains(&&id)
    })
}
