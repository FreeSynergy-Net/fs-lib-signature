//! Pattern: Specification (chain of rules) – every rule is a small object behind one trait; a new rule is a new
//! type in the list, the existing ones stay untouched.
//!
//! A signature counts only if the gate rules and ALL key rules accept it. The first refusal ends the chain
//! and becomes the reason in `SignatureOutcome::Refused`. Nothing is loosened by a later rule (fail closed).

mod algorithms;
mod candidate;
mod key_validity;
mod revocation;
mod rule;
mod rule_set;
mod self_signatures;
mod signature_time;
mod signature_type;
mod signing_key;

pub(crate) use candidate::Candidate;
pub(crate) use rule::{GateRule, KeyRule};
pub(crate) use rule_set::RuleSet;
pub(crate) use self_signatures::newest_self_signature;
