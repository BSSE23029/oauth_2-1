//! Compile-time-bounded in-memory storage for a single authorization server.
//!
//! Client, grant, and token budgets are independent const generics. No heap or
//! global mutable state is used. Authorization codes are removed on first lookup,
//! expired slots are reused, and sensitive code/token bytes use constant-time
//! comparisons. Durability, multi-core locking, and cross-process transactions
//! require a deployment-specific backend.

use subtle::ConstantTimeEq;

use crate::{
    AuthorizationCode, AuthorizationGrant, ClientId, RedirectUri, ServerStorage, Token, TokenRecord,
};

/// Stable validation and independent resource-capacity failures.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FixedStorageError {
    InvalidClientId,
    InvalidRedirectUri,
    ClientCapacity,
    GrantCapacity,
    TokenCapacity,
    AuthorizationCodeCollision,
    TokenCollision,
}

#[derive(Clone, Copy)]
struct RegisteredClient {
    client_id: ClientId,
    redirect_uri: RedirectUri,
}

/// Fixed RAM backend parameterized by client, pending-grant, and active-token counts.
pub struct FixedServerStorage<const CLIENTS: usize, const GRANTS: usize, const TOKENS: usize> {
    clients: [Option<RegisteredClient>; CLIENTS],
    grants: [Option<AuthorizationGrant>; GRANTS],
    tokens: [Option<TokenRecord>; TOKENS],
}

impl<const CLIENTS: usize, const GRANTS: usize, const TOKENS: usize>
    FixedServerStorage<CLIENTS, GRANTS, TOKENS>
{
    /// Inputs: no runtime values.
    /// Outputs: an empty backend with capacities fixed by const generics.
    /// Logic: initializes every bounded table slot to absent.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            clients: [None; CLIENTS],
            grants: [None; GRANTS],
            tokens: [None; TOKENS],
        }
    }

    /// Inputs: exclusive backend access and borrowed client/redirect strings.
    /// Outputs: idempotent registration success or a typed bound/capacity error.
    /// Logic: validates bounded ownership, accepts an exact duplicate, then fills one free slot.
    ///
    /// # Errors
    /// Returns the invalid field or `ClientCapacity` when no slot remains.
    pub fn register_client(
        &mut self,
        client_id: &str,
        redirect_uri: &str,
    ) -> Result<(), FixedStorageError> {
        let client_id = ClientId::new(client_id).ok_or(FixedStorageError::InvalidClientId)?;
        let redirect_uri =
            RedirectUri::new(redirect_uri).ok_or(FixedStorageError::InvalidRedirectUri)?;
        if self.clients.iter().flatten().any(|registered| {
            registered.client_id == client_id && registered.redirect_uri == redirect_uri
        }) {
            return Ok(());
        }
        let slot = self
            .clients
            .iter_mut()
            .find(|slot| slot.is_none())
            .ok_or(FixedStorageError::ClientCapacity)?;
        *slot = Some(RegisteredClient {
            client_id,
            redirect_uri,
        });
        Ok(())
    }

    // Inputs: current epoch seconds. Outputs: no value; expired grants are removed.
    // Logic: scans the full bounded table and clears `now >= expires_at` records.
    fn purge_grants(&mut self, now: u64) {
        for slot in &mut self.grants {
            if slot.as_ref().is_some_and(|grant| now >= grant.expires_at()) {
                *slot = None;
            }
        }
    }

    // Inputs: current epoch seconds. Outputs: no value; expired tokens are removed.
    // Logic: scans the full bounded table and clears `now >= expires_at` records.
    fn purge_tokens(&mut self, now: u64) {
        for slot in &mut self.tokens {
            if slot
                .as_ref()
                .is_some_and(|record| now >= record.session().expires_at())
            {
                *slot = None;
            }
        }
    }
}

impl<const CLIENTS: usize, const GRANTS: usize, const TOKENS: usize> Default
    for FixedServerStorage<CLIENTS, GRANTS, TOKENS>
{
    /// Inputs: no runtime values. Outputs: an empty fixed backend.
    /// Logic: delegates to `new` so default and explicit construction are identical.
    fn default() -> Self {
        Self::new()
    }
}

impl<const CLIENTS: usize, const GRANTS: usize, const TOKENS: usize> ServerStorage
    for FixedServerStorage<CLIENTS, GRANTS, TOKENS>
{
    type Error = FixedStorageError;

    /// Inputs: borrowed client and redirect strings.
    /// Outputs: whether the exact registered pair exists.
    /// Logic: validates bounds and scans all occupied client slots without prefix matching.
    fn validate_client(&self, client_id: &str, redirect_uri: &str) -> bool {
        let (Some(client_id), Some(redirect_uri)) =
            (ClientId::new(client_id), RedirectUri::new(redirect_uri))
        else {
            return false;
        };
        self.clients.iter().flatten().any(|registered| {
            registered.client_id == client_id && registered.redirect_uri == redirect_uri
        })
    }

    /// Inputs: exclusive backend, owned grant, and current epoch seconds.
    /// Outputs: stored success or collision/capacity failure.
    /// Logic: purges expiry, compares every occupied code in constant time, then fills one slot.
    fn store_grant(&mut self, grant: AuthorizationGrant, now: u64) -> Result<(), Self::Error> {
        self.purge_grants(now);
        let mut collision = subtle::Choice::from(0);
        for stored in self.grants.iter().flatten() {
            collision |= stored.code().ct_eq(grant.code());
        }
        if bool::from(collision) {
            return Err(FixedStorageError::AuthorizationCodeCollision);
        }
        let slot = self
            .grants
            .iter_mut()
            .find(|slot| slot.is_none())
            .ok_or(FixedStorageError::GrantCapacity)?;
        *slot = Some(grant);
        Ok(())
    }

    /// Inputs: exclusive backend and exact authorization code.
    /// Outputs: removed matching grant or absence.
    /// Logic: compares every occupied code in constant time and removes at most one match.
    fn consume_grant(
        &mut self,
        code: &AuthorizationCode,
    ) -> Result<Option<AuthorizationGrant>, Self::Error> {
        let mut found = None;
        for (index, slot) in self.grants.iter().enumerate() {
            if slot
                .as_ref()
                .is_some_and(|grant| bool::from(grant.code().ct_eq(code)))
            {
                found = Some(index);
            }
        }
        Ok(found.and_then(|index| self.grants[index].take()))
    }

    /// Inputs: exclusive backend, owned token record, and current epoch seconds.
    /// Outputs: stored success or collision/capacity failure.
    /// Logic: purges expiry, compares all occupied tokens in constant time, then fills one slot.
    fn store_token(&mut self, token: TokenRecord, now: u64) -> Result<(), Self::Error> {
        self.purge_tokens(now);
        let mut collision = subtle::Choice::from(0);
        for stored in self.tokens.iter().flatten() {
            collision |= stored.session().token().ct_eq(token.session().token());
        }
        if bool::from(collision) {
            return Err(FixedStorageError::TokenCollision);
        }
        let slot = self
            .tokens
            .iter_mut()
            .find(|slot| slot.is_none())
            .ok_or(FixedStorageError::TokenCapacity)?;
        *slot = Some(token);
        Ok(())
    }

    /// Inputs: exclusive backend, exact token bytes, and current epoch seconds.
    /// Outputs: whether a matching unexpired token exists.
    /// Logic: purges expiry then constant-time compares against every occupied token slot.
    fn is_token_valid(&mut self, token: &Token, now: u64) -> Result<bool, Self::Error> {
        self.purge_tokens(now);
        let mut valid = subtle::Choice::from(0);
        for record in self.tokens.iter().flatten() {
            valid |= record.session().token().ct_eq(token);
        }
        Ok(bool::from(valid))
    }

    /// Inputs: exclusive backend and exact token bytes.
    /// Outputs: whether one matching token was removed.
    /// Logic: scans all occupied slots with constant-time comparisons before removal.
    fn revoke_token(&mut self, token: &Token) -> Result<bool, Self::Error> {
        let mut found = None;
        for (index, slot) in self.tokens.iter().enumerate() {
            if slot
                .as_ref()
                .is_some_and(|record| bool::from(record.session().token().ct_eq(token)))
            {
                found = Some(index);
            }
        }
        if let Some(index) = found {
            self.tokens[index] = None;
            Ok(true)
        } else {
            Ok(false)
        }
    }
}
