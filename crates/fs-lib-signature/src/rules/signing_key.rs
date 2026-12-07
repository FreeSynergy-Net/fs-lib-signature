//! Pattern: Specification – the key that verified must be allowed to sign DATA (rule 2).
//!
//! Primary key: the key flags of its newest valid self-signature include "sign". Subkey: its newest valid binding
//! has the "sign" flag AND carries a valid back signature (embedded primary-key binding, checked here again;
//! `verify_bindings` of rPGP checks it at load as well). No key flags at all: refused.

use super::{Candidate, KeyRule};
use crate::signature::Refusal;

/// Refuses a key that is not a signing key.
pub(super) struct MaySignData;

impl KeyRule for MaySignData {
    fn check(&self, c: &Candidate<'_>) -> Result<(), Refusal> {
        let Some(binding) = c.binding() else {
            return Err(Refusal::NotASigningKey);
        };
        if !binding.key_flags().sign() {
            return Err(Refusal::NotASigningKey);
        }
        if let Some(sub) = c.sub {
            let back_ok = binding.embedded_signature().is_some_and(|b| {
                b.verify_primary_key_binding(&sub.key, &c.primary.primary_key)
                    .is_ok()
            });
            if !back_ok {
                return Err(Refusal::NotASigningKey);
            }
        }
        Ok(())
    }
}
