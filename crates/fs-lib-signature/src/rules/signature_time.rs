//! Pattern: Specification – the signature must carry a sane creation time and must not be expired (rule 4, signature side).

use super::{Candidate, KeyRule};
use crate::signature::Refusal;

/// A signature may be at most this far ahead of `now` (clock difference).
const FUTURE_SLACK_SECS: u64 = 24 * 60 * 60;

/// Refuses a signature without creation time, one from more than 24 h in the future and one that expired at `now`.
pub(super) struct SignatureTimeSane;

impl KeyRule for SignatureTimeSane {
    fn check(&self, c: &Candidate<'_>) -> Result<(), Refusal> {
        let Some(t) = c.signed_at() else {
            return Err(Refusal::BadTime);
        };
        if t > c.now.saturating_add(FUTURE_SLACK_SECS) {
            return Err(Refusal::BadTime);
        }
        match c
            .sig
            .signature_expiration_time()
            .map(::pgp::types::Duration::as_secs)
        {
            Some(secs) if secs > 0 && t.saturating_add(u64::from(secs)) <= c.now => {
                Err(Refusal::SignatureExpired)
            }
            _ => Ok(()),
        }
    }
}
