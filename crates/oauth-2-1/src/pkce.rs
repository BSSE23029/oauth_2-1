//! RFC 7636 S256 derivation and verification.
//!
//! Inputs and outputs have exact sizes, work stays on the stack, and verification
//! is constant-time. Entropy acquisition and secret persistence are non-goals.

use base64ct::{Base64UrlUnpadded, Encoding};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::{PkceChallenge, PkceVerifier};

/// Stateless PKCE S256 operations shared by both roles.
pub struct PkceEngine;

impl PkceEngine {
    /// Inputs: 32 bytes supplied by a cryptographically secure hardware-backed RNG.
    /// Outputs: a 43-byte verifier and its 43-byte S256 challenge.
    /// Logic: base64url-encodes entropy, hashes the encoded verifier, then encodes the digest.
    ///
    /// # Panics
    /// This cannot panic with the exact array sizes in the signature: base64url
    /// encoding of 32 bytes without padding is always exactly 43 bytes.
    #[must_use]
    pub fn create(entropy: &[u8; 32]) -> (PkceVerifier, PkceChallenge) {
        let mut verifier = [0_u8; 43];
        Base64UrlUnpadded::encode(entropy, &mut verifier)
            .expect("32 input bytes always encode to 43 output bytes");
        let challenge = Self::derive(&verifier);
        (verifier, challenge)
    }

    /// Inputs: an exact-size verifier and expected S256 challenge.
    /// Outputs: `true` only for a constant-time exact match.
    /// Logic: derives the candidate challenge and compares every byte with `subtle`.
    #[must_use]
    pub fn verify(verifier: &PkceVerifier, expected: &PkceChallenge) -> bool {
        bool::from(Self::derive(verifier).ct_eq(expected))
    }

    // Inputs: an exact-size verifier. Outputs: its S256 challenge.
    // Logic: hashes all verifier bytes and base64url-encodes the 32-byte digest.
    fn derive(verifier: &PkceVerifier) -> PkceChallenge {
        let digest = Sha256::digest(verifier);
        let mut challenge = [0_u8; 43];
        Base64UrlUnpadded::encode(&digest, &mut challenge)
            .expect("32 digest bytes always encode to 43 output bytes");
        challenge
    }
}
