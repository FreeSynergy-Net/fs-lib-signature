//! Pattern: Specification – the two rule traits of the chain.

use super::candidate::Candidate;
use ::pgp::packet::Signature;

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
