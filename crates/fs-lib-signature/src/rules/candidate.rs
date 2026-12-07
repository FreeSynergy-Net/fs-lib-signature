//! Pattern: Specification – the value a key rule judges: a signature and the key component that verified it.

use ::pgp::composed::{SignedPublicKey, SignedPublicSubKey};
use ::pgp::packet::Signature;
use ::pgp::types::KeyDetails;

use super::self_signatures::{newest_binding, newest_self_signature};

/// A signature that verified against the primary key (`sub` is `None`) or against one subkey.
pub(crate) struct Candidate<'a> {
    pub sig: &'a Signature,
    pub primary: &'a SignedPublicKey,
    pub sub: Option<&'a SignedPublicSubKey>,
    /// Seconds since the epoch.
    pub now: u64,
}

impl Candidate<'_> {
    /// The newest valid self-signature of the key component that made the signature.
    pub fn binding(&self) -> Option<&Signature> {
        match self.sub {
            None => newest_self_signature(self.primary),
            Some(sub) => newest_binding(self.primary, sub),
        }
    }

    /// Creation time of the signature in seconds since the epoch.
    pub fn signed_at(&self) -> Option<u64> {
        self.sig.created().map(|t| u64::from(t.as_secs()))
    }
}

/// Creation time of the primary key and of the subkey, in seconds, each with its expiry rule.
pub(crate) fn created_secs(created: ::pgp::types::Timestamp) -> u64 {
    u64::from(created.as_secs())
}

/// Seconds since the epoch of the key component that made the signature.
pub(crate) fn component_created(c: &Candidate<'_>) -> u64 {
    created_secs(
        c.sub
            .map_or_else(|| c.primary.created_at(), KeyDetails::created_at),
    )
}
