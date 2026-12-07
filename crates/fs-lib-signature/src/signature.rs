//! Pattern: Strategy (`SignatureVerifier`) plus Specification (`SignaturePolicy`) – the check is swappable, the trust rule is a small predicate.
//!
//! Without a valid signature from a trusted key the policy is not satisfied.

/// Fingerprint of the built-in `OpenPGP` key (ADR 0051).
pub const TRUSTED_FINGERPRINT: &str = "16A4A3EE563AEF51FCF0C55DED7B57C4A1904342";

/// Why a signature is refused although the data and the key may be fine.
///
/// The reasons are rules of the check (CHANGELOG 0.2.0); new ones may come, so match with a fallback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Refusal {
    /// The key that made the signature may not sign data (no "sign" key flag, no key flags, no valid back signature).
    NotASigningKey,
    /// The subkey that made the signature is revoked.
    Revoked,
    /// The key (or the primary key above a subkey) was expired when the signature was made.
    KeyExpired,
    /// The signature carries its own expiry and it has passed.
    SignatureExpired,
    /// A weak algorithm: MD5, SHA-1, RIPEMD-160, RSA below 2048 bits, DSA or `ElGamal`.
    WeakAlgorithm,
    /// Not a document signature in binary mode (text mode, certification, any other type).
    /// A signature of a type rPGP cannot verify is refused without cryptographic check.
    WrongSignatureType,
    /// No creation time, a creation time before the key existed, or more than 24 h in the future.
    BadTime,
}

/// Result of checking a download against its signature.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SignatureOutcome {
    /// The signature is good, the key may be used, and the key is the one with this fingerprint
    /// (the primary key's fingerprint, also when a subkey signed).
    Valid {
        /// Fingerprint of the trusted key.
        fingerprint: String,
    },
    /// The signature does not match the data (or is not readable).
    Invalid,
    /// There is no signature.
    Missing,
    /// The signature names an issuer (fingerprint, else key id; upper-case hex) that is not in the key set.
    UnknownKey {
        /// The issuer the signature names.
        issuer: String,
    },
    /// The signature is good (see [`Refusal::WrongSignatureType`] for the one exception), but the key may not
    /// be used for it, or the signature breaks a rule.
    Refused {
        /// Fingerprint of the trusted key whose component made the signature; `None` when refused before any key.
        fingerprint: Option<String>,
        /// Which rule refused it.
        reason: Refusal,
    },
}

/// Pattern: Strategy – checks bytes against a detached signature; the `OpenPGP` library sits behind it.
pub trait SignatureVerifier: Sync {
    /// Verifies `data` against `signature`; `None` means no signature was delivered.
    /// Time-dependent rules use the system clock; see `PgpVerifier::verify_at` to give the time.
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
            SignatureOutcome::UnknownKey {
                issuer: "AAAA".to_owned(),
            },
            SignatureOutcome::Refused {
                fingerprint: Some(TRUSTED_FINGERPRINT.to_owned()),
                reason: Refusal::Revoked,
            },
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
