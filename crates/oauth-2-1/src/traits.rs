//! Platform boundaries for time and role-specific persistence.
//!
//! Implementations may use registers, flash, EEPROM, or host databases, but must
//! preserve atomic single-use grant consumption. Transport and SQL APIs do not
//! leak into the protocol core.

use crate::{AuthorizationCode, AuthorizationGrant, Session};

/// Monotonic or wall-clock seconds used solely for protocol expiry decisions.
pub trait Clock {
    /// Inputs: shared clock access and platform time state.
    /// Outputs: current seconds in one stable epoch chosen by the implementation.
    /// Logic: implementations must not move backward during an active flow.
    fn now_seconds(&self) -> u64;
}

/// Persistence required by a single OAuth client role.
pub trait ClientStorage {
    type Error;

    /// Inputs: exclusive backend access and one owned session.
    /// Outputs: success after durable replacement, or a backend error.
    /// Logic: atomically replaces the active session where hardware permits.
    ///
    /// # Errors
    /// Returns an implementation-defined, stable backend error when persistence fails.
    fn save_session(&mut self, session: Session) -> Result<(), Self::Error>;

    /// Inputs: exclusive backend access because embedded devices may mutate bus state while reading.
    /// Outputs: the active session, absence, or a stable backend error.
    /// Logic: reads exactly one bounded slot without changing it.
    ///
    /// # Errors
    /// Returns an implementation-defined, stable backend error when reading fails.
    fn load_session(&mut self) -> Result<Option<Session>, Self::Error>;
}

/// Persistence and registration policy required by an authorization server.
pub trait ServerStorage {
    type Error;

    /// Inputs: borrowed client and redirect identifiers.
    /// Outputs: whether the exact pair is registered.
    /// Logic: implementations must compare the entire redirect URI, never a prefix.
    fn validate_client(&self, client_id: &str, redirect_uri: &str) -> bool;

    /// Inputs: exclusive backend access and one bounded grant.
    /// Outputs: durable success or a backend error.
    /// Logic: rejects or replaces collisions according to backend policy.
    ///
    /// # Errors
    /// Returns an implementation-defined, stable backend error when persistence fails.
    fn store_grant(&mut self, grant: AuthorizationGrant) -> Result<(), Self::Error>;

    /// Inputs: exclusive backend access and an exact 16-byte code.
    /// Outputs: the removed grant, absence, or a backend error.
    /// Logic: fetch and invalidation must be one atomic operation to prevent replay.
    ///
    /// # Errors
    /// Returns an implementation-defined error only when atomic consumption fails.
    fn consume_grant(
        &mut self,
        code: &AuthorizationCode,
    ) -> Result<Option<AuthorizationGrant>, Self::Error>;

    /// Inputs: exclusive backend access and one token session.
    /// Outputs: durable success or a backend error.
    /// Logic: stores only bounded metadata; authorization indexing is backend policy.
    ///
    /// # Errors
    /// Returns an implementation-defined, stable backend error when persistence fails.
    fn store_token(&mut self, session: Session) -> Result<(), Self::Error>;
}
