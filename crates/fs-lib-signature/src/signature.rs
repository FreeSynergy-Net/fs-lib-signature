//! Pattern: Strategy (`SignatureVerifier`) plus Specification (`SignaturePolicy`) – the check is swappable, the trust rule is a small predicate.
//!
//! Without a valid signature from a trusted key the policy is not satisfied.

/// Fingerprint of the built-in `OpenPGP` key (ADR 0051).
pub const TRUSTED_FINGERPRINT: &str = "16A4A3EE563AEF51FCF0C55DED7B57C4A1904342";

/// Result of checking a download against its signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureOutcome {
    /// The signature is good and made by the key with this fingerprint.
    Valid {
        /// Fingerprint of the signing key.
        fingerprint: String,
    },
    /// The signature does not match the data.
    Invalid,
    /// There is no signature.
    Missing,
    /// The signing key is not known to the launcher.
    UnknownKey,
}

/// Pattern: Strategy – checks bytes against a detached signature; the `OpenPGP` library sits behind it.
pub trait SignatureVerifier: Sync {
    /// Verifies `data` against `signature`; `None` means no signature was delivered.
    fn verify(&self, data: &[u8], signature: Option<&[u8]>) -> SignatureOutcome;
}

/// The rule "only the trusted key counts".
#[derive(Debug, Clone)]
pub struct SignaturePolicy {
    trusted: Vec<String>,
}

impl Default for SignaturePolicy {
    fn default() -> Self {
        Self {
            trusted: vec![TRUSTED_FINGERPRINT.to_owned()],
        }
    }
}

impl SignaturePolicy {
    /// A policy trusting another fingerprint (for tests).
    #[must_use]
    pub fn with_fingerprint(trusted: &str) -> Self {
        Self {
            trusted: vec![trusted.to_owned()],
        }
    }

    /// Additionally trusts `fingerprint` (a test key of a local source, chosen explicitly by the person);
    /// the built-in key stays trusted.
    #[must_use]
    pub fn also_trusting(mut self, fingerprint: &str) -> Self {
        self.trusted.push(fingerprint.to_owned());
        self
    }

    /// True when the outcome is a valid signature by a trusted key.
    #[must_use]
    pub fn is_satisfied_by(&self, outcome: &SignatureOutcome) -> bool {
        matches!(outcome, SignatureOutcome::Valid { fingerprint } if self.trusted.iter().any(|t| fingerprint.eq_ignore_ascii_case(t)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid(fp: &str) -> SignatureOutcome {
        SignatureOutcome::Valid {
            fingerprint: fp.to_owned(),
        }
    }

    #[test]
    fn policy_trusts_only_the_built_in_key_and_what_is_added() {
        let p = SignaturePolicy::default();
        assert!(p.is_satisfied_by(&valid(TRUSTED_FINGERPRINT)));
        assert!(p.is_satisfied_by(&valid(&TRUSTED_FINGERPRINT.to_lowercase())));
        assert!(!p.is_satisfied_by(&valid("AAAA")));
        for o in [
            SignatureOutcome::Invalid,
            SignatureOutcome::Missing,
            SignatureOutcome::UnknownKey,
        ] {
            assert!(!p.is_satisfied_by(&o));
        }
        let p = p.also_trusting("BBBB");
        assert!(p.is_satisfied_by(&valid("bbbb")));
        assert!(p.is_satisfied_by(&valid(TRUSTED_FINGERPRINT)));
        assert!(!p.is_satisfied_by(&valid("CCCC")));
        let only = SignaturePolicy::with_fingerprint("DDDD");
        assert!(only.is_satisfied_by(&valid("dddd")));
        assert!(!only.is_satisfied_by(&valid(TRUSTED_FINGERPRINT)));
    }
}
