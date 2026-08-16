//! OAuth client state machine independent of storage and hardware.
//!
//! At most one verifier is retained, all buffers are fixed-size, and completing a
//! flow consumes verifier state. HTTP redirects and user interaction are non-goals.

use rand_core::{CryptoRng, RngCore};

use crate::{ClientStorage, Clock, PkceChallenge, PkceEngine, PkceVerifier, Session, Token};

/// Errors produced while persisting or calculating client session state.
#[derive(Debug, Eq, PartialEq)]
pub enum ClientError<E> {
    ClockOverflow,
    Storage(E),
}

/// Generic client role over injected entropy, time, and persistence.
pub struct Client<'a, R, C, S> {
    identifier: &'a str,
    rng: R,
    clock: C,
    storage: S,
    pending_verifier: Option<PkceVerifier>,
}

impl<'a, R, C, S> Client<'a, R, C, S>
where
    R: RngCore + CryptoRng,
    C: Clock,
    S: ClientStorage,
{
    /// Inputs: borrowed client ID plus owned entropy, clock, and storage adapters.
    /// Outputs: an idle client with no pending secret.
    /// Logic: stores dependencies without allocating or touching hardware eagerly.
    #[must_use]
    pub const fn new(client_id: &'a str, rng: R, clock: C, storage: S) -> Self {
        Self {
            identifier: client_id,
            rng,
            clock,
            storage,
            pending_verifier: None,
        }
    }

    /// Inputs: exclusive client access and its cryptographic RNG.
    /// Outputs: a fresh S256 challenge; replaces and clears any older verifier.
    /// Logic: fills 32 bytes, derives PKCE values, clears entropy, and retains the verifier.
    pub fn start_authorization(&mut self) -> PkceChallenge {
        let mut entropy = [0_u8; 32];
        self.rng.fill_bytes(&mut entropy);
        let (verifier, challenge) = PkceEngine::create(&entropy);
        entropy.fill(0);
        if let Some(mut previous) = self.pending_verifier.replace(verifier) {
            previous.fill(0);
        }
        challenge
    }

    /// Inputs: exclusive client access.
    /// Outputs: the pending verifier once, or `None` when no flow is active.
    /// Logic: removes verifier ownership so callers cannot accidentally reuse client state.
    pub const fn take_verifier(&mut self) -> Option<PkceVerifier> {
        self.pending_verifier.take()
    }

    /// Inputs: exclusive client access, token bytes, and TTL seconds.
    /// Outputs: persisted success, clock overflow, or the storage error unchanged.
    /// Logic: checked-adds TTL to current time and replaces the active session.
    ///
    /// # Errors
    /// Returns `ClockOverflow` for an unrepresentable expiry or `Storage` unchanged.
    pub fn complete_authorization(
        &mut self,
        token: Token,
        ttl_seconds: u64,
    ) -> Result<(), ClientError<S::Error>> {
        let expires_at = self
            .clock
            .now_seconds()
            .checked_add(ttl_seconds)
            .ok_or(ClientError::ClockOverflow)?;
        self.storage
            .save_session(Session::new(token, expires_at))
            .map_err(ClientError::Storage)
    }

    /// Inputs: exclusive client access because embedded storage reads may mutate bus state.
    /// Outputs: active session, absence, or backend error.
    /// Logic: delegates one bounded read without applying expiry policy.
    ///
    /// # Errors
    /// Returns the storage adapter's error unchanged when the slot cannot be read.
    pub fn session(&mut self) -> Result<Option<Session>, S::Error> {
        self.storage.load_session()
    }

    /// Inputs: shared client access. Outputs: configured identifier. Logic: returns its borrow.
    #[must_use]
    pub const fn client_id(&self) -> &str {
        self.identifier
    }
}

impl<R, C, S> Drop for Client<'_, R, C, S> {
    // Inputs: exclusive access during destruction. Outputs: verifier bytes overwritten.
    // Logic: clears retained secret material before fields leave scope.
    fn drop(&mut self) {
        if let Some(verifier) = &mut self.pending_verifier {
            verifier.fill(0);
        }
    }
}
