//! Thin ownership root for a dual-role embedded OAuth application.
//!
//! The wrapper groups client/server state, consent policy, and a bounded refresh-token
//! table so an executable can construct one top-level value. It performs no
//! peripheral initialization, global allocation, scheduling, logging, or panic
//! setup; architecture entry crates retain those responsibilities explicitly.

use crate::{
    evaluate_consent, ClientId, ConsentError, ConsentPolicy, FixedRefreshTokens, ScopeSet, Server,
};

/// Owned application services with a compile-time refresh-lineage budget.
pub struct OAuthApplication<CL, R, C, S, P, const REFRESH_RECORDS: usize> {
    client: CL,
    server: Server<R, C, S>,
    consent: P,
    refresh_tokens: FixedRefreshTokens<REFRESH_RECORDS>,
}

impl<CL, R, C, S, P, const REFRESH_RECORDS: usize>
    OAuthApplication<CL, R, C, S, P, REFRESH_RECORDS>
{
    /// Inputs: initialized client/server roles and application-owned consent adapter.
    /// Outputs: one composition root with an empty bounded refresh-token table.
    /// Logic: takes ownership of capabilities without I/O, globals, or allocation.
    #[must_use]
    pub const fn new(client: CL, server: Server<R, C, S>, consent: P) -> Self {
        Self {
            client,
            server,
            consent,
            refresh_tokens: FixedRefreshTokens::new(),
        }
    }

    /// Inputs: exclusive application access.
    /// Outputs: exclusive access to the configured OAuth client role.
    /// Logic: lends the owned client without imposing its concrete adapter types.
    pub const fn client_mut(&mut self) -> &mut CL {
        &mut self.client
    }

    /// Inputs: exclusive application access.
    /// Outputs: exclusive access to the authorization-server state machine.
    /// Logic: lends the owned server while preserving the composition root.
    pub const fn server_mut(&mut self) -> &mut Server<R, C, S> {
        &mut self.server
    }

    /// Inputs: exclusive application access.
    /// Outputs: exclusive access to the consent adapter for platform event handling.
    /// Logic: lends the owned adapter without installing global policy.
    pub const fn consent_mut(&mut self) -> &mut P {
        &mut self.consent
    }

    /// Inputs: exclusive application access.
    /// Outputs: exclusive access to the bounded refresh lineage manager.
    /// Logic: lends the table so endpoint orchestration can issue or rotate tokens.
    pub const fn refresh_tokens_mut(&mut self) -> &mut FixedRefreshTokens<REFRESH_RECORDS> {
        &mut self.refresh_tokens
    }
}

impl<CL, R, C, S, P: ConsentPolicy, const REFRESH_RECORDS: usize>
    OAuthApplication<CL, R, C, S, P, REFRESH_RECORDS>
{
    /// Inputs: validated client identity and complete requested scope set.
    /// Outputs: the policy-approved subset or typed denial/escalation/policy error.
    /// Logic: delegates one decision and enforces the non-escalation invariant.
    ///
    /// # Errors
    /// Returns the stable consent boundary error without modifying server/token state.
    pub fn authorize_scopes(
        &mut self,
        client_id: ClientId,
        requested: ScopeSet,
    ) -> Result<ScopeSet, ConsentError<P::Error>> {
        evaluate_consent(&mut self.consent, client_id, requested)
    }
}
