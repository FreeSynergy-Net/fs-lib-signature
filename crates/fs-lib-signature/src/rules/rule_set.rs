//! Pattern: Specification (chain of rules) – the ordered list of rule objects.

use ::pgp::packet::Signature;

use super::candidate::Candidate;
use super::rule::{GateRule, KeyRule};
use super::{algorithms, key_validity, revocation, signature_time, signature_type, signing_key};
use crate::signature::Refusal;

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
