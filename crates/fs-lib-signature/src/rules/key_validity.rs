//! Pattern: Specification – key and subkey were valid at the time of SIGNING (rule 4, key side).
//!
//! Judged at the signature's creation time `t`, not at `now`: an expired built-in key must not brick a self-update
//! of something signed while the key was valid; a leaked key is handled by revocation and catalog freshness.

use ::pgp::packet::Signature;

use super::candidate::{component_created, created_secs};
use super::{Candidate, KeyRule, newest_self_signature};
use crate::signature::Refusal;
use ::pgp::types::KeyDetails;

/// Refuses a signature made before the key existed or after the key (or its primary) expired.
pub(super) struct KeyValidAtSigning;

/// `Ok` when a key created at `created` with the expiry of `binding` is valid at `t`.
fn valid_at(created: u64, binding: Option<&Signature>, t: u64) -> Result<(), Refusal> {
    if created > t {
        return Err(Refusal::BadTime);
    }
    let lifetime = binding
        .and_then(Signature::key_expiration_time)
        .map_or(0, |d| u64::from(d.as_secs()));
    if lifetime > 0 && created.saturating_add(lifetime) <= t {
        return Err(Refusal::KeyExpired);
    }
    Ok(())
}

impl KeyRule for KeyValidAtSigning {
    fn check(&self, c: &Candidate<'_>) -> Result<(), Refusal> {
        let t = c.signed_at().ok_or(Refusal::BadTime)?;
        valid_at(
            created_secs(c.primary.created_at()),
            newest_self_signature(c.primary),
            t,
        )?;
        if c.sub.is_some() {
            valid_at(component_created(c), c.binding(), t)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_without_binding_never_expires_but_must_exist_before_t() {
        assert_eq!(valid_at(10, None, 10), Ok(()));
        assert_eq!(valid_at(11, None, 10), Err(Refusal::BadTime));
    }
}
