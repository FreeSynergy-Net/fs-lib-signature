//! Pattern: Adapter – rPGP (crate `pgp`, unchanged) behind the trait `SignatureVerifier`; the acceptance rules are
//! a chain of rule objects (`crate::rules`, pattern Specification).
//!
//! Standard: `OpenPGP` detached signatures (RFC 9580, RFC 4880).

use std::fmt::Write;
use std::io::Cursor;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::signature::{SignatureOutcome, SignatureVerifier};
use ::pgp::composed::{Deserializable, DetachedSignature, SignedPublicKey};
use ::pgp::types::KeyDetails;

use crate::components::{components, named_issuer, names_a_key_of, verifies};
use crate::rules::{Candidate, RuleSet};

/// Why a key could not be trusted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyError {
    /// Not a readable public key.
    Unreadable,
    /// The key carries a revocation.
    Revoked,
}

/// Checks detached signatures against a fixed set of trusted public keys.
#[derive(Debug)]
pub struct PgpVerifier {
    keys: Vec<::pgp::composed::SignedPublicKey>,
    rules: RuleSet,
}

const BUILTIN_KEY: &str = include_str!("../keys/release-signing-key.asc");

impl PgpVerifier {
    /// A verifier trusting only the built-in FreeSynergy release key.
    ///
    /// # Panics
    /// Never in a correct build: the file is part of the crate and tested.
    #[must_use]
    pub fn builtin() -> Self {
        Self::from_armored(&[BUILTIN_KEY]).expect("built-in release key is valid")
    }

    /// The built-in key plus one more armored public key (a test key of a local source, chosen by the person).
    ///
    /// # Errors
    /// `Unreadable` or `Revoked` for the extra key.
    pub fn builtin_and(extra: &str) -> Result<Self, KeyError> {
        Self::from_armored(&[BUILTIN_KEY, extra])
    }

    /// A verifier trusting the given armored public keys.
    ///
    /// # Errors
    /// `Unreadable` or `Revoked` for the first key that is not acceptable.
    pub fn from_armored(keys: &[&str]) -> Result<Self, KeyError> {
        let mut parsed = Vec::new();
        for armored in keys {
            let (key, _) =
                SignedPublicKey::from_string(armored).map_err(|_| KeyError::Unreadable)?;
            if key.verify_bindings().is_err() {
                return Err(KeyError::Unreadable);
            }
            if !key.details.revocation_signatures.is_empty() {
                return Err(KeyError::Revoked);
            }
            parsed.push(key);
        }
        Ok(Self {
            keys: parsed,
            rules: RuleSet::standard(),
        })
    }

    /// Fingerprints of the trusted keys, upper-case hex.
    #[must_use]
    pub fn fingerprints(&self) -> Vec<String> {
        self.keys.iter().map(hex_fingerprint).collect()
    }
}

fn hex_fingerprint(key: &SignedPublicKey) -> String {
    key.fingerprint()
        .as_bytes()
        .iter()
        .fold(String::new(), |mut s, b| {
            let _ = write!(s, "{b:02X}");
            s
        })
}

fn now_secs(now: SystemTime) -> u64 {
    now.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

impl PgpVerifier {
    /// Verifies `data` against `signature` as of `now` (the time-dependent rules judge the signature against it).
    ///
    /// A signature counts only if a trusted key (primary or subkey) verifies it AND every rule of the check
    /// accepts it: see [`Refusal`] and the CHANGELOG of 0.2.0.
    #[must_use]
    pub fn verify_at(
        &self,
        data: &[u8],
        signature: Option<&[u8]>,
        now: SystemTime,
    ) -> SignatureOutcome {
        let Some(bytes) = signature else {
            return SignatureOutcome::Missing;
        };
        let Ok((sig, _)) = DetachedSignature::from_armor_single(Cursor::new(bytes)) else {
            return SignatureOutcome::Invalid;
        };
        let sig = &sig.signature;
        if let Err(reason) = self.rules.gate(sig) {
            return SignatureOutcome::Refused {
                fingerprint: None,
                reason,
            };
        }
        let now = now_secs(now);
        let mut refused = None;
        for key in &self.keys {
            for sub in components(key) {
                if !verifies(sig, key, sub, data) {
                    continue;
                }
                let candidate = Candidate {
                    sig,
                    primary: key,
                    sub,
                    now,
                };
                match self.rules.check(&candidate) {
                    Ok(()) => {
                        return SignatureOutcome::Valid {
                            fingerprint: hex_fingerprint(key),
                        };
                    }
                    Err(reason) => {
                        refused.get_or_insert(SignatureOutcome::Refused {
                            fingerprint: Some(hex_fingerprint(key)),
                            reason,
                        });
                    }
                }
            }
        }
        if let Some(outcome) = refused {
            return outcome;
        }
        match named_issuer(sig) {
            Some(issuer) if !self.keys.iter().any(|k| names_a_key_of(sig, k)) => {
                SignatureOutcome::UnknownKey { issuer }
            }
            _ => SignatureOutcome::Invalid,
        }
    }
}

impl SignatureVerifier for PgpVerifier {
    fn verify(&self, data: &[u8], signature: Option<&[u8]>) -> SignatureOutcome {
        self.verify_at(data, signature, SystemTime::now())
    }
}
