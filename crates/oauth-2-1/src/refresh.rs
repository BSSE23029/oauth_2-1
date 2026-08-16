//! Fixed-capacity refresh-token rotation with family replay detection.
//!
//! Each rotation retains the used ancestor as a tombstone until the common
//! absolute expiry. Replaying any ancestor revokes every record in that family.
//! Storage cost is therefore explicit and bounded by a const generic. This RAM
//! implementation is not durable or multi-core atomic; deployments requiring
//! reset survival must preserve the same transition semantics in secure storage.

use rand_core::{CryptoRng, RngCore};
use subtle::ConstantTimeEq;

use crate::{ClientId, ScopeSet};

/// Opaque entropy-bearing refresh-token bytes.
pub type RefreshToken = [u8; 32];
/// Stable identifier shared by all rotations descended from one authorization.
pub type RefreshFamilyId = [u8; 16];

/// Public metadata returned when a refresh token is issued or rotated.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RefreshGrant {
    token: RefreshToken,
    family_id: RefreshFamilyId,
    client_id: ClientId,
    scope: ScopeSet,
    expires_at: u64,
}

impl RefreshGrant {
    /// Inputs: shared grant access. Outputs: exact secret token bytes. Logic: returns a borrow.
    #[must_use]
    pub const fn token(&self) -> &RefreshToken {
        &self.token
    }

    /// Inputs: shared grant access. Outputs: exact lineage identifier. Logic: returns a borrow.
    #[must_use]
    pub const fn family_id(&self) -> &RefreshFamilyId {
        &self.family_id
    }

    /// Inputs: shared grant access. Outputs: bound client ID. Logic: returns a copy.
    #[must_use]
    pub const fn client_id(&self) -> ClientId {
        self.client_id
    }

    /// Inputs: shared grant access. Outputs: authorized scope set. Logic: returns a copy.
    #[must_use]
    pub const fn scope(&self) -> ScopeSet {
        self.scope
    }

    /// Inputs: shared grant access. Outputs: exclusive absolute expiry seconds.
    /// Logic: returns immutable family metadata.
    #[must_use]
    pub const fn expires_at(&self) -> u64 {
        self.expires_at
    }
}

/// Stable issuance, rotation, and replay outcomes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RefreshError {
    Entropy,
    Capacity,
    Collision,
    Unknown,
    Expired,
    ReplayDetected,
    Revoked,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RefreshState {
    Active,
    Used,
    Revoked,
}

#[derive(Clone, Copy)]
struct RefreshRecord {
    grant: RefreshGrant,
    state: RefreshState,
}

/// Bounded in-memory refresh-token lineage store.
pub struct FixedRefreshTokens<const RECORDS: usize> {
    records: [Option<RefreshRecord>; RECORDS],
}

impl<const RECORDS: usize> FixedRefreshTokens<RECORDS> {
    /// Inputs: no runtime values. Outputs: an empty store with compile-time capacity.
    /// Logic: initializes each record slot as absent without heap allocation.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            records: [None; RECORDS],
        }
    }

    /// Inputs: hardware entropy, client/scope binding, exclusive expiry, and current seconds.
    /// Outputs: a new active family root or typed entropy/capacity/expiry failure.
    /// Logic: reserves a slot, creates independent family/token entropy, then stores atomically in RAM.
    ///
    /// # Errors
    /// Returns `Expired`, `Capacity`, `Entropy`, or `Collision` without issuing a token.
    pub fn issue<R: RngCore + CryptoRng>(
        &mut self,
        rng: &mut R,
        client_id: ClientId,
        scope: ScopeSet,
        expires_at: u64,
        now: u64,
    ) -> Result<RefreshGrant, RefreshError> {
        self.purge_expired(now);
        if now >= expires_at {
            return Err(RefreshError::Expired);
        }
        let slot = self
            .records
            .iter()
            .position(Option::is_none)
            .ok_or(RefreshError::Capacity)?;
        let mut family_id = [0; 16];
        let mut token = [0; 32];
        rng.try_fill_bytes(&mut family_id)
            .map_err(|_| RefreshError::Entropy)?;
        rng.try_fill_bytes(&mut token)
            .map_err(|_| RefreshError::Entropy)?;
        if self.family_exists(&family_id) || self.token_exists(&token) {
            return Err(RefreshError::Collision);
        }
        let grant = RefreshGrant {
            token,
            family_id,
            client_id,
            scope,
            expires_at,
        };
        self.records[slot] = Some(RefreshRecord {
            grant,
            state: RefreshState::Active,
        });
        Ok(grant)
    }

    /// Inputs: hardware entropy, exact presented token, and current epoch seconds.
    /// Outputs: a single-use successor retaining family/client/scope/expiry bindings.
    /// Logic: detects replay before allocating a slot; replay revokes the complete family.
    ///
    /// # Errors
    /// Returns typed unknown, expired, replay, revoked, capacity, entropy, or collision outcomes.
    pub fn rotate<R: RngCore + CryptoRng>(
        &mut self,
        rng: &mut R,
        presented: &RefreshToken,
        now: u64,
    ) -> Result<RefreshGrant, RefreshError> {
        let index = self.find_token(presented).ok_or(RefreshError::Unknown)?;
        let Some(record) = self.records[index] else {
            return Err(RefreshError::Unknown);
        };
        match record.state {
            RefreshState::Used => {
                self.revoke_family(&record.grant.family_id);
                return Err(RefreshError::ReplayDetected);
            }
            RefreshState::Revoked => return Err(RefreshError::Revoked),
            RefreshState::Active if now >= record.grant.expires_at => {
                if let Some(matched) = self.records[index].as_mut() {
                    matched.state = RefreshState::Revoked;
                }
                return Err(RefreshError::Expired);
            }
            RefreshState::Active => {}
        }
        self.purge_expired_except(now, index);
        let slot = self
            .records
            .iter()
            .position(Option::is_none)
            .ok_or(RefreshError::Capacity)?;
        let mut token = [0; 32];
        rng.try_fill_bytes(&mut token)
            .map_err(|_| RefreshError::Entropy)?;
        if self.token_exists(&token) {
            return Err(RefreshError::Collision);
        }
        let successor = RefreshGrant {
            token,
            ..record.grant
        };
        self.records[slot] = Some(RefreshRecord {
            grant: successor,
            state: RefreshState::Active,
        });
        if let Some(matched) = self.records[index].as_mut() {
            matched.state = RefreshState::Used;
        }
        Ok(successor)
    }

    // Inputs: current seconds. Outputs: no value. Logic: clears every expired family record.
    fn purge_expired(&mut self, now: u64) {
        for slot in &mut self.records {
            if slot
                .as_ref()
                .is_some_and(|record| now >= record.grant.expires_at)
            {
                *slot = None;
            }
        }
    }

    // Inputs: current seconds and protected match. Outputs: no value.
    // Logic: clears expired non-matching records while preserving the presented outcome.
    fn purge_expired_except(&mut self, now: u64, protected: usize) {
        for (index, slot) in self.records.iter_mut().enumerate() {
            if index != protected
                && slot
                    .as_ref()
                    .is_some_and(|record| now >= record.grant.expires_at)
            {
                *slot = None;
            }
        }
    }

    // Inputs: exact token. Outputs: matching slot index. Logic: scans all records constant-time.
    fn find_token(&self, token: &RefreshToken) -> Option<usize> {
        let mut found = None;
        for (index, record) in self.records.iter().enumerate() {
            if record
                .as_ref()
                .is_some_and(|record| bool::from(record.grant.token.ct_eq(token)))
            {
                found = Some(index);
            }
        }
        found
    }

    // Inputs: exact token. Outputs: collision presence. Logic: scans all records constant-time.
    fn token_exists(&self, token: &RefreshToken) -> bool {
        self.find_token(token).is_some()
    }

    // Inputs: family ID. Outputs: collision presence. Logic: ORs all constant-time comparisons.
    fn family_exists(&self, family: &RefreshFamilyId) -> bool {
        self.records.iter().flatten().fold(false, |found, record| {
            found | bool::from(record.grant.family_id.ct_eq(family))
        })
    }

    // Inputs: compromised family ID. Outputs: no value. Logic: marks every match revoked.
    fn revoke_family(&mut self, family: &RefreshFamilyId) {
        for record in self.records.iter_mut().flatten() {
            if bool::from(record.grant.family_id.ct_eq(family)) {
                record.state = RefreshState::Revoked;
            }
        }
    }
}

impl<const RECORDS: usize> Default for FixedRefreshTokens<RECORDS> {
    /// Inputs: no values. Outputs: empty bounded store. Logic: delegates to `new`.
    fn default() -> Self {
        Self::new()
    }
}
