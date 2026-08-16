//! OAuth client state machine independent of storage and hardware.
//!
//! At most one verifier is retained, all buffers are fixed-size, and completing a
//! flow consumes verifier state. HTTP redirects and user interaction are non-goals.

use rand_core::{CryptoRng, RngCore};
use subtle::ConstantTimeEq;

use crate::{
    AuthorizationState, ClientStorage, Clock, PkceChallenge, PkceEngine, PkceVerifier, Session,
    Token,
};

/// Errors produced while persisting or calculating client session state.
#[derive(Debug, Eq, PartialEq)]
pub enum ClientError<E> {
    Entropy,
    ClockOverflow,
    Storage(E),
}

/// Public values emitted when a client starts one authorization flow.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuthorizationStart {
    challenge: PkceChallenge,
    state: AuthorizationState,
}

impl AuthorizationStart {
    /// Inputs: shared start-result access. Outputs: exact S256 challenge.
    /// Logic: returns a borrow of public request material.
    #[must_use]
    pub const fn challenge(&self) -> &PkceChallenge {
        &self.challenge
    }

    /// Inputs: shared start-result access. Outputs: exact anti-forgery state nonce.
    /// Logic: returns public request material that the server must echo unchanged.
    #[must_use]
    pub const fn state(&self) -> &AuthorizationState {
        &self.state
    }
}

struct PendingAuthorization {
    verifier: PkceVerifier,
    state: AuthorizationState,
}

/// Generic client role over injected entropy, time, and persistence.
pub struct Client<'a, R, C, S> {
    identifier: &'a str,
    rng: R,
    clock: C,
    storage: S,
    pending: Option<PendingAuthorization>,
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
            pending: None,
        }
    }

    /// Inputs: exclusive client access and its cryptographic RNG.
    /// Outputs: fresh challenge/state values, or a hardware entropy failure.
    /// Logic: clears old state, fills 48 bytes fallibly, derives PKCE, and retains secrets.
    ///
    /// # Errors
    /// Returns `Entropy` when the injected cryptographic RNG reports a health failure.
    pub fn start_authorization(&mut self) -> Result<AuthorizationStart, ClientError<S::Error>> {
        self.discard_verifier();
        let mut entropy = [0_u8; 32];
        self.rng
            .try_fill_bytes(&mut entropy)
            .map_err(|_| ClientError::Entropy)?;
        let mut state = [0_u8; 16];
        if self.rng.try_fill_bytes(&mut state).is_err() {
            entropy.fill(0);
            return Err(ClientError::Entropy);
        }
        let (verifier, challenge) = PkceEngine::create(&entropy);
        entropy.fill(0);
        self.pending = Some(PendingAuthorization { verifier, state });
        Ok(AuthorizationStart { challenge, state })
    }

    /// Inputs: exclusive client access.
    /// Outputs: the pending verifier once, or `None` when no flow is active.
    /// Logic: removes verifier ownership so callers cannot accidentally reuse client state.
    pub fn take_verifier(&mut self) -> Option<PkceVerifier> {
        self.pending.take().map(|mut pending| {
            pending.state.fill(0);
            pending.verifier
        })
    }

    /// Inputs: exclusive client access and the state returned by the server.
    /// Outputs: verifier only for a constant-time match; pending state is always consumed.
    /// Logic: removes pending secrets, compares every state byte, and clears rejected material.
    pub fn verify_state_and_take_verifier(
        &mut self,
        returned_state: &AuthorizationState,
    ) -> Option<PkceVerifier> {
        let mut pending = self.pending.take()?;
        let matches = bool::from(pending.state.ct_eq(returned_state));
        pending.state.fill(0);
        if matches {
            Some(pending.verifier)
        } else {
            pending.verifier.fill(0);
            None
        }
    }

    /// Inputs: exclusive client access.
    /// Outputs: no value; any pending verifier bytes are overwritten and removed.
    /// Logic: clears secret state when a flow is rejected or locally cancelled.
    pub fn discard_verifier(&mut self) {
        if let Some(mut pending) = self.pending.take() {
            pending.verifier.fill(0);
            pending.state.fill(0);
        }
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
        if let Some(pending) = &mut self.pending {
            pending.verifier.fill(0);
            pending.state.fill(0);
        }
    }
}
