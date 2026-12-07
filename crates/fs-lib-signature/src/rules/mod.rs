//! Pattern: Specification (chain of rules) – every rule is a small object behind one trait; a new rule is a new
//! type in the list, the existing ones stay untouched.
//!
//! A signature counts only if the gate rules and ALL key rules accept it. The first refusal ends the chain
//! and becomes the reason in `SignatureOutcome::Refused`. Nothing is loosened by a later rule (fail closed).

mod algorithms;
mod key_validity;
mod revocation;
mod signature_time;
mod signature_type;
mod signing_key;

use ::pgp::composed::{SignedPublicKey, SignedPublicSubKey};
use ::pgp::packet::{Signature, SignatureType};
use ::pgp::types::{KeyDetails, Tag};

use crate::signature::Refusal;

/// Pattern: Specification – a rule on the signature alone, asked BEFORE any key is tried.
pub(crate) trait GateRule {
    /// `Ok` when the signature may be looked at; the reason when it must be refused whatever the key.
    fn check(&self, sig: &Signature) -> Result<(), Refusal>;
}

/// Pattern: Specification – a rule on a signature that a key component has verified cryptographically.
pub(crate) trait KeyRule {
    /// `Ok` when the verified signature may count; the reason otherwise.
    fn check(&self, c: &Candidate<'_>) -> Result<(), Refusal>;
}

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

/// The ordered rules of this crate.
#[derive(Debug)]
pub(crate) struct RuleSet {
    gates: Vec<Box<dyn GateRule + Send + Sync>>,
    keys: Vec<Box<dyn KeyRule + Send + Sync>>,
}

impl RuleSet {
    /// The rules of the reviewer's decision (CHANGELOG 0.2.0), strictest information first.
    pub fn standard() -> Self {
        Self {
            gates: vec![Box::new(signature_type::DataSignatureType)],
            keys: vec![
                Box::new(revocation::SubkeyNotRevoked),
                Box::new(signing_key::MaySignData),
                Box::new(algorithms::StrongAlgorithms),
                Box::new(signature_time::SignatureTimeSane),
                Box::new(key_validity::KeyValidAtSigning),
            ],
        }
    }

    pub fn gate(&self, sig: &Signature) -> Result<(), Refusal> {
        self.gates.iter().try_for_each(|r| r.check(sig))
    }

    pub fn check(&self, c: &Candidate<'_>) -> Result<(), Refusal> {
        self.keys.iter().try_for_each(|r| r.check(c))
    }
}

impl std::fmt::Debug for dyn GateRule + Send + Sync {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("GateRule")
    }
}

impl std::fmt::Debug for dyn KeyRule + Send + Sync {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KeyRule")
    }
}
