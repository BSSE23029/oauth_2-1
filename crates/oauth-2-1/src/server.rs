//! Authorization-server state transitions over bounded domain records.
//!
//! Registration and atomic persistence are delegated, while this module enforces
//! expiry, single-use codes, PKCE S256, and checked lifetimes. Consent and transport
//! endpoint parsing are intentionally outside this boundary.

use rand_core::{CryptoRng, RngCore};

use crate::{
    AuthorizationCode, AuthorizationGrant, AuthorizationRequest, ClientId, Clock, PkceEngine,
    PkceVerifier, ServerStorage, Session, Token,
};

/// Authorization-code lifetime in seconds, with expiry exclusive at the endpoint.
pub const AUTHORIZATION_CODE_TTL_SECONDS: u64 = 60;
/// Access-token lifetime in seconds used by both role orchestrators.
pub const ACCESS_TOKEN_TTL_SECONDS: u64 = 3_600;

/// Stable protocol categories plus the storage adapter's native error.
#[derive(Debug, Eq, PartialEq)]
pub enum ServerError<E> {
    Entropy,
    InvalidClient,
    ClientIdTooLong,
    InvalidCode,
    ExpiredCode,
    PkceMismatch,
    ClockOverflow,
    Storage(E),
}

/// Generic authorization-server role over injected entropy, time, and persistence.
pub struct Server<R, C, S> {
    rng: R,
    clock: C,
    storage: S,
}

impl<R, C, S> Server<R, C, S>
where
    R: RngCore + CryptoRng,
    C: Clock,
    S: ServerStorage,
{
    /// Inputs: owned entropy, clock, and storage adapters.
    /// Outputs: a server ready to process endpoint-independent requests.
    /// Logic: stores platform capabilities without allocating or eager I/O.
    #[must_use]
    pub const fn new(rng: R, clock: C, storage: S) -> Self {
        Self {
            rng,
            clock,
            storage,
        }
    }

    /// Inputs: exclusive server access and a borrowed authorization request.
    /// Outputs: a 16-byte code or a typed validation/time/storage error.
    /// Logic: validates registration, bounds the client ID, creates entropy, and persists a 60-second grant.
    ///
    /// # Errors
    /// Returns a stable validation or clock category, or wraps the storage error unchanged.
    pub fn authorize(
        &mut self,
        request: AuthorizationRequest<'_>,
    ) -> Result<AuthorizationCode, ServerError<S::Error>> {
        if !self
            .storage
            .validate_client(request.client_id, request.redirect_uri)
        {
            return Err(ServerError::InvalidClient);
        }
        let client_id = ClientId::new(request.client_id).ok_or(ServerError::ClientIdTooLong)?;
        let expires_at = self
            .clock
            .now_seconds()
            .checked_add(AUTHORIZATION_CODE_TTL_SECONDS)
            .ok_or(ServerError::ClockOverflow)?;
        let mut code = [0_u8; 16];
        self.rng
            .try_fill_bytes(&mut code)
            .map_err(|_| ServerError::Entropy)?;
        self.storage
            .store_grant(AuthorizationGrant::new(
                code,
                request.challenge,
                client_id,
                expires_at,
            ))
            .map_err(ServerError::Storage)?;
        Ok(code)
    }

    /// Inputs: exclusive server access, exact code, and verifier bytes.
    /// Outputs: a fresh 32-byte token or a typed one-time exchange error.
    /// Logic: atomically consumes first, rejects expiry/mismatch, then persists a one-hour token.
    ///
    /// # Errors
    /// Returns a stable code, expiry, PKCE, or clock category, or wraps storage errors unchanged.
    pub fn exchange_code(
        &mut self,
        code: &AuthorizationCode,
        verifier: &PkceVerifier,
    ) -> Result<Token, ServerError<S::Error>> {
        let grant = self
            .storage
            .consume_grant(code)
            .map_err(ServerError::Storage)?
            .ok_or(ServerError::InvalidCode)?;
        let now = self.clock.now_seconds();
        if now >= grant.expires_at() {
            return Err(ServerError::ExpiredCode);
        }
        if !PkceEngine::verify(verifier, grant.challenge()) {
            return Err(ServerError::PkceMismatch);
        }
        let expires_at = now
            .checked_add(ACCESS_TOKEN_TTL_SECONDS)
            .ok_or(ServerError::ClockOverflow)?;
        let mut token = [0_u8; 32];
        self.rng
            .try_fill_bytes(&mut token)
            .map_err(|_| ServerError::Entropy)?;
        self.storage
            .store_token(Session::new(token, expires_at))
            .map_err(ServerError::Storage)?;
        Ok(token)
    }
}
