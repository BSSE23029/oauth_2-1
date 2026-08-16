use core::num::NonZeroU32;

use oauth_2_1::{
    AuthorizationGrant, AuthorizationRequest, Clock, PkceEngine, Server, ServerError,
    ServerStorage, TokenRecord,
};
use rand_core::{CryptoRng, Error as RngError, RngCore};

struct ClockAt(u64);
impl Clock for ClockAt {
    fn now_seconds(&self) -> u64 {
        self.0
    }
}

struct ZeroRng;
impl RngCore for ZeroRng {
    fn next_u32(&mut self) -> u32 {
        0
    }
    fn next_u64(&mut self) -> u64 {
        0
    }
    fn fill_bytes(&mut self, bytes: &mut [u8]) {
        bytes.fill(0);
    }
    fn try_fill_bytes(&mut self, bytes: &mut [u8]) -> Result<(), RngError> {
        self.fill_bytes(bytes);
        Ok(())
    }
}
impl CryptoRng for ZeroRng {}

struct FailingRng;
impl RngCore for FailingRng {
    fn next_u32(&mut self) -> u32 {
        0
    }
    fn next_u64(&mut self) -> u64 {
        0
    }
    fn fill_bytes(&mut self, bytes: &mut [u8]) {
        bytes.fill(0);
    }
    fn try_fill_bytes(&mut self, _bytes: &mut [u8]) -> Result<(), RngError> {
        Err(NonZeroU32::new(RngError::CUSTOM_START).unwrap().into())
    }
}
impl CryptoRng for FailingRng {}

#[derive(Default)]
struct Slots {
    grant: Option<AuthorizationGrant>,
}
impl ServerStorage for Slots {
    type Error = ();
    fn validate_client(&self, client_id: &str, redirect_uri: &str) -> bool {
        client_id == "node" && redirect_uri == "cb"
    }
    fn store_grant(&mut self, grant: AuthorizationGrant, _now: u64) -> Result<(), Self::Error> {
        self.grant = Some(grant);
        Ok(())
    }
    fn consume_grant(
        &mut self,
        code: &[u8; 16],
    ) -> Result<Option<AuthorizationGrant>, Self::Error> {
        Ok(
            if self
                .grant
                .as_ref()
                .is_some_and(|value| value.code() == code)
            {
                self.grant.take()
            } else {
                None
            },
        )
    }
    fn store_token(&mut self, _token: TokenRecord, _now: u64) -> Result<(), Self::Error> {
        Ok(())
    }
    fn is_token_valid(&mut self, _token: &[u8; 32], _now: u64) -> Result<bool, Self::Error> {
        Ok(false)
    }
    fn revoke_token(&mut self, _token: &[u8; 32]) -> Result<bool, Self::Error> {
        Ok(false)
    }
}

#[test]
fn server_rejects_unknown_clients_and_code_replay() {
    let (_, challenge) = PkceEngine::create(&[1; 32]);
    let mut server = Server::new(ZeroRng, ClockAt(10), Slots::default());
    assert_eq!(
        server.authorize(AuthorizationRequest::new(
            "unknown", "cb", challenge, [0; 16]
        )),
        Err(ServerError::InvalidClient)
    );

    let code = server
        .authorize(AuthorizationRequest::new("node", "cb", challenge, [0; 16]))
        .unwrap();
    let (verifier, _) = PkceEngine::create(&[1; 32]);
    assert!(server.exchange_code("node", &code, &verifier).is_ok());
    assert_eq!(
        server.exchange_code("node", &code, &verifier),
        Err(ServerError::InvalidCode)
    );
}

#[test]
fn server_consumes_an_expired_code_without_issuing_a_token() {
    let (verifier, challenge) = PkceEngine::create(&[2; 32]);
    let client_id = oauth_2_1::ClientId::new("node").unwrap();
    let grant = AuthorizationGrant::new([9; 16], challenge, client_id, 10);
    let mut server = Server::new(ZeroRng, ClockAt(10), Slots { grant: Some(grant) });

    assert_eq!(
        server.exchange_code("node", &[9; 16], &verifier),
        Err(ServerError::ExpiredCode)
    );
    assert_eq!(
        server.exchange_code("node", &[9; 16], &verifier),
        Err(ServerError::InvalidCode)
    );
}

#[test]
fn server_reports_hardware_entropy_failure() {
    let (_, challenge) = PkceEngine::create(&[1; 32]);
    let mut server = Server::new(FailingRng, ClockAt(10), Slots::default());
    assert_eq!(
        server.authorize(AuthorizationRequest::new("node", "cb", challenge, [0; 16])),
        Err(ServerError::Entropy)
    );
}

#[test]
fn server_consumes_a_code_presented_by_the_wrong_client() {
    let (verifier, challenge) = PkceEngine::create(&[4; 32]);
    let mut server = Server::new(ZeroRng, ClockAt(10), Slots::default());
    let code = server
        .authorize(AuthorizationRequest::new("node", "cb", challenge, [0; 16]))
        .unwrap();

    assert_eq!(
        server.exchange_code("other", &code, &verifier),
        Err(ServerError::ClientMismatch)
    );
    assert_eq!(
        server.exchange_code("node", &code, &verifier),
        Err(ServerError::InvalidCode)
    );
}
