use oauth_2_1::{
    AuthorizationGrant, ClientId, FixedServerStorage, FixedStorageError, PkceEngine, ServerStorage,
    Session, TokenRecord,
};

// Inputs: repeated code byte and absolute expiry. Outputs: deterministic grant fixture.
// Logic: derives a matching fixed challenge and owns a bounded client identifier.
fn grant(code: u8, expires_at: u64) -> AuthorizationGrant {
    let (_, challenge) = PkceEngine::create(&[code; 32]);
    AuthorizationGrant::new(
        [code; 16],
        challenge,
        ClientId::new("node").unwrap(),
        expires_at,
    )
}

// Inputs: repeated token byte and absolute expiry. Outputs: deterministic token fixture.
// Logic: binds one session to the same bounded fixture client.
fn token(value: u8, expires_at: u64) -> TokenRecord {
    TokenRecord::new(
        Session::new([value; 32], expires_at),
        ClientId::new("node").unwrap(),
    )
}

#[test]
fn client_registry_covers_zero_exact_and_one_over_capacity() {
    let mut zero = FixedServerStorage::<0, 0, 0>::new();
    assert_eq!(
        zero.register_client("node", "coap://node/callback"),
        Err(FixedStorageError::ClientCapacity)
    );

    let mut one = FixedServerStorage::<1, 0, 0>::new();
    one.register_client("node", "coap://node/callback").unwrap();
    assert!(one.validate_client("node", "coap://node/callback"));
    assert!(!one.validate_client("node", "coap://attacker/callback"));
    assert_eq!(
        one.register_client("other", "coap://other/callback"),
        Err(FixedStorageError::ClientCapacity)
    );
}

#[test]
fn grant_table_consumes_once_and_enforces_its_independent_budget() {
    let mut zero = FixedServerStorage::<0, 0, 0>::new();
    assert_eq!(
        zero.store_grant(grant(1, 100), 0),
        Err(FixedStorageError::GrantCapacity)
    );

    let mut one = FixedServerStorage::<0, 1, 0>::new();
    one.store_grant(grant(1, 100), 0).unwrap();
    assert_eq!(
        one.store_grant(grant(2, 100), 0),
        Err(FixedStorageError::GrantCapacity)
    );
    assert!(one.consume_grant(&[1; 16]).unwrap().is_some());
    assert!(one.consume_grant(&[1; 16]).unwrap().is_none());
}

#[test]
fn token_table_validates_time_and_reuses_expired_capacity() {
    let mut zero = FixedServerStorage::<0, 0, 0>::new();
    assert_eq!(
        zero.store_token(token(1, 100), 0),
        Err(FixedStorageError::TokenCapacity)
    );

    let mut one = FixedServerStorage::<0, 0, 1>::new();
    one.store_token(token(1, 100), 0).unwrap();
    assert!(one.is_token_valid(&[1; 32], 99).unwrap());
    assert!(one.revoke_token(&[1; 32]).unwrap());
    assert!(!one.revoke_token(&[1; 32]).unwrap());
    assert!(!one.is_token_valid(&[1; 32], 99).unwrap());
    one.store_token(token(1, 100), 0).unwrap();
    assert!(!one.is_token_valid(&[1; 32], 100).unwrap());
    one.store_token(token(2, 200), 100).unwrap();
    assert!(one.is_token_valid(&[2; 32], 199).unwrap());
    assert_eq!(
        one.store_token(token(3, 300), 199),
        Err(FixedStorageError::TokenCapacity)
    );
}

#[test]
fn registry_rejects_malformed_bounded_identifiers() {
    let mut storage = FixedServerStorage::<1, 0, 0>::new();
    assert_eq!(
        storage.register_client("", "callback"),
        Err(FixedStorageError::InvalidClientId)
    );
    assert_eq!(
        storage.register_client("node", ""),
        Err(FixedStorageError::InvalidRedirectUri)
    );
}
