//! Application-facing consent policy for bounded OAuth scopes.
//!
//! The protocol core asks a policy whether a resource owner grants a requested
//! scope set and verifies that the response cannot escalate permissions. User
//! interaction, identity, persistence, and display/input drivers remain outside
//! this module so headless and interactive devices can use the same contract.

use crate::{ClientId, ScopeSet};

/// A resource owner's completed authorization decision.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConsentDecision {
    /// The authorization request was refused.
    Denied,
    /// The exact requested subset approved by the resource owner.
    Granted(ScopeSet),
}

/// Stable consent outcomes plus the application's native policy error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConsentError<E> {
    /// The resource owner or non-interactive policy denied authorization.
    Denied,
    /// The policy attempted to grant a token absent from the requested set.
    ScopeEscalation,
    /// The policy could not produce a decision.
    Policy(E),
}

/// Application boundary that may drive UI or deterministic headless policy.
pub trait ConsentPolicy {
    type Error;

    /// Inputs: exclusive policy access, validated client identity, and requested scopes.
    /// Outputs: a completed decision or an application-defined policy failure.
    /// Logic: implementations may interact with a user but must return bounded values.
    ///
    /// # Errors
    /// Returns a stable implementation-defined error when no decision can be obtained.
    fn decide(
        &mut self,
        client_id: ClientId,
        requested: ScopeSet,
    ) -> Result<ConsentDecision, Self::Error>;
}

/// Inputs: a consent adapter, validated client ID, and complete requested scope set.
///
/// Outputs: the granted subset or a denial, escalation, or native policy error.
/// Logic: obtains one decision and rejects any token not present in the request.
///
/// # Errors
/// Returns `Denied`, `ScopeEscalation`, or wraps the policy's native failure.
pub fn evaluate_consent<P: ConsentPolicy>(
    policy: &mut P,
    client_id: ClientId,
    requested: ScopeSet,
) -> Result<ScopeSet, ConsentError<P::Error>> {
    match policy
        .decide(client_id, requested)
        .map_err(ConsentError::Policy)?
    {
        ConsentDecision::Denied => Err(ConsentError::Denied),
        ConsentDecision::Granted(granted) if granted.is_subset_of(&requested) => Ok(granted),
        ConsentDecision::Granted(_) => Err(ConsentError::ScopeEscalation),
    }
}
