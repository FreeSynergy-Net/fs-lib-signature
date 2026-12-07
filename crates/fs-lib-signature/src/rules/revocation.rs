//! Pattern: Specification – a subkey with a revocation signature never signs, whenever it was revoked (rule 3).
//!
//! A revocation of the whole key is refused when the key set is made (`PgpVerifier::from_armored`).

use ::pgp::packet::SignatureType;

use super::{Candidate, KeyRule};
use crate::signature::Refusal;

/// Refuses a subkey that carries any subkey-revocation signature. Fail closed: a revocation that does not
/// verify would be refused too (the key set refuses to load it anyway), it can never make a key MORE trusted.
pub(super) struct SubkeyNotRevoked;

impl KeyRule for SubkeyNotRevoked {
    fn check(&self, c: &Candidate<'_>) -> Result<(), Refusal> {
        let revoked = c.sub.is_some_and(|s| {
            s.signatures
                .iter()
                .any(|x| x.typ() == Some(SignatureType::SubkeyRevocation))
        });
        if revoked {
            Err(Refusal::Revoked)
        } else {
            Ok(())
        }
    }
}
