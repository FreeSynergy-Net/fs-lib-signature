//! Pattern: Specification – no weak algorithm anywhere in the chain of trust (rule 5).
//!
//! Refused: data, binding and back signatures hashed with MD5, SHA-1 or RIPEMD-160 (and unknown hashes);
//! RSA keys below 2048 bits, DSA and `ElGamal` keys – for the signing key and for the primary key above it.

use ::pgp::composed::SignedPublicKey;
use ::pgp::crypto::hash::HashAlgorithm;
use ::pgp::crypto::public_key::PublicKeyAlgorithm;
use ::pgp::packet::Signature;
use ::pgp::ser::Serialize;
use ::pgp::types::{KeyDetails, PublicParams};

use super::{Candidate, KeyRule};
use crate::signature::Refusal;

/// Refuses weak hashes and weak key algorithms.
pub(super) struct StrongAlgorithms;

const MIN_RSA_BITS: u16 = 2048;

fn weak_hash(sig: &Signature) -> bool {
    !matches!(
        sig.hash_alg(),
        Some(
            HashAlgorithm::Sha224
                | HashAlgorithm::Sha256
                | HashAlgorithm::Sha384
                | HashAlgorithm::Sha512
                | HashAlgorithm::Sha3_256
                | HashAlgorithm::Sha3_512
        )
    )
}

/// Bit length of an RSA modulus from the first two bytes of the serialised parameters (the MPI header).
fn rsa_bits(serialised: &[u8]) -> u16 {
    serialised
        .first_chunk::<2>()
        .map_or(0, |b| u16::from_be_bytes(*b))
}

fn weak_key(key: &impl KeyDetails) -> bool {
    match key.algorithm() {
        PublicKeyAlgorithm::DSA
        | PublicKeyAlgorithm::Elgamal
        | PublicKeyAlgorithm::ElgamalEncrypt => true,
        PublicKeyAlgorithm::RSA | PublicKeyAlgorithm::RSASign | PublicKeyAlgorithm::RSAEncrypt => {
            match key.public_params() {
                PublicParams::RSA(p) => p.to_bytes().map_or(true, |b| rsa_bits(&b) < MIN_RSA_BITS),
                _ => true,
            }
        }
        _ => false,
    }
}

fn weak_chain(primary: &SignedPublicKey, c: &Candidate<'_>) -> bool {
    let binding = c.binding();
    weak_hash(c.sig)
        || binding.is_some_and(weak_hash)
        || binding
            .and_then(Signature::embedded_signature)
            .is_some_and(weak_hash)
        || weak_key(primary)
        || c.sub.is_some_and(|s| weak_key(&s.key))
}

impl KeyRule for StrongAlgorithms {
    fn check(&self, c: &Candidate<'_>) -> Result<(), Refusal> {
        if weak_chain(c.primary, c) {
            Err(Refusal::WeakAlgorithm)
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rsa_below_2048_bits_is_weak_by_the_mpi_header() {
        assert_eq!(rsa_bits(&[0x04, 0x00, 0xFF]), 1024);
        assert!(rsa_bits(&[0x04, 0x00]) < MIN_RSA_BITS);
        assert!(rsa_bits(&[0x08, 0x00]) >= MIN_RSA_BITS);
        assert_eq!(rsa_bits(&[0x08]), 0);
    }
}
