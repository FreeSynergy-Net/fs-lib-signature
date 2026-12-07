//! Pattern: Specification – only a document signature in binary mode counts (rule 1).

use ::pgp::packet::{Signature, SignatureType};

use super::GateRule;
use crate::signature::Refusal;

/// Refuses text-mode signatures, certifications and every other type.
pub(super) struct DataSignatureType;

impl GateRule for DataSignatureType {
    fn check(&self, sig: &Signature) -> Result<(), Refusal> {
        match sig.typ() {
            Some(SignatureType::Binary) => Ok(()),
            _ => Err(Refusal::WrongSignatureType),
        }
    }
}
