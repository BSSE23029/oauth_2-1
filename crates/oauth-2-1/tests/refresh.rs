use oauth_2_1::{ClientId, FixedRefreshTokens, RefreshError, ScopeSet};
use rand_core::{CryptoRng, Error as RngError, RngCore};

struct CounterRng(u8);

impl RngCore for CounterRng {
    fn next_u32(&mut self) -> u32 {
        u32::from(self.0)
    }

    fn next_u64(&mut self) -> u64 {
        u64::from(self.0)
    }

    fn fill_bytes(&mut self, bytes: &mut [u8]) {
        bytes.fill(self.0);
        self.0 = self.0.wrapping_add(1);
    }

    fn try_fill_bytes(&mut self, bytes: &mut [u8]) -> Result<(), RngError> {
        self.fill_bytes(bytes);
        Ok(())
    }
}

impl CryptoRng for CounterRng {}

#[test]
fn rotation_preserves_client_scope_family_and_expiry() {
    let mut tokens = FixedRefreshTokens::<3>::new();
    let mut rng = CounterRng(1);
    let client = ClientId::new("sensor").unwrap();
    let scope = ScopeSet::parse("read write").unwrap();
    let first = tokens.issue(&mut rng, client, scope, 100, 10).unwrap();
    let second = tokens.rotate(&mut rng, first.token(), 20).unwrap();

    assert_ne!(first.token(), second.token());
    assert_eq!(first.family_id(), second.family_id());
    assert_eq!(second.client_id(), client);
    assert_eq!(second.scope(), scope);
    assert_eq!(second.expires_at(), 100);
}

#[test]
fn replay_of_a_rotated_token_revokes_its_active_family() {
    let mut tokens = FixedRefreshTokens::<3>::new();
    let mut rng = CounterRng(1);
    let first = tokens
        .issue(
            &mut rng,
            ClientId::new("sensor").unwrap(),
            ScopeSet::empty(),
            100,
            10,
        )
        .unwrap();
    let second = tokens.rotate(&mut rng, first.token(), 20).unwrap();

    assert_eq!(
        tokens.rotate(&mut rng, first.token(), 21),
        Err(RefreshError::ReplayDetected)
    );
    assert_eq!(
        tokens.rotate(&mut rng, second.token(), 22),
        Err(RefreshError::Revoked)
    );
}

#[test]
fn refresh_capacity_and_expiry_fail_closed_at_boundaries() {
    let mut rng = CounterRng(1);
    let client = ClientId::new("sensor").unwrap();
    let mut zero = FixedRefreshTokens::<0>::new();
    assert_eq!(
        zero.issue(&mut rng, client, ScopeSet::empty(), 100, 10),
        Err(RefreshError::Capacity)
    );

    let mut one = FixedRefreshTokens::<1>::new();
    let token = one
        .issue(&mut rng, client, ScopeSet::empty(), 20, 10)
        .unwrap();
    assert_eq!(
        one.rotate(&mut rng, token.token(), 19),
        Err(RefreshError::Capacity)
    );
    assert_eq!(
        one.rotate(&mut rng, token.token(), 20),
        Err(RefreshError::Expired)
    );
}
