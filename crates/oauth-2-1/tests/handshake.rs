use oauth_2_1::{
    AuthorizationRequest, Client, ClientStorage, Clock, Server, ServerStorage, Session, TokenRecord,
};
use rand_core::{CryptoRng, Error as RngError, RngCore};

const CLIENT_ID: &str = "sensor-node";
const REDIRECT_URI: &str = "coap://sensor-node/callback";

#[derive(Clone, Copy)]
struct FixedClock(u64);

impl Clock for FixedClock {
    fn now_seconds(&self) -> u64 {
        self.0
    }
}

struct DeterministicRng(u8);

impl RngCore for DeterministicRng {
    fn next_u32(&mut self) -> u32 {
        let mut bytes = [0_u8; 4];
        self.fill_bytes(&mut bytes);
        u32::from_le_bytes(bytes)
    }

    fn next_u64(&mut self) -> u64 {
        let mut bytes = [0_u8; 8];
        self.fill_bytes(&mut bytes);
        u64::from_le_bytes(bytes)
    }

    fn fill_bytes(&mut self, destination: &mut [u8]) {
        for byte in destination {
            *byte = self.0;
            self.0 = self.0.wrapping_add(1);
        }
    }

    fn try_fill_bytes(&mut self, destination: &mut [u8]) -> Result<(), RngError> {
        self.fill_bytes(destination);
        Ok(())
    }
}

impl CryptoRng for DeterministicRng {}

#[derive(Default)]
struct ClientSlot(Option<Session>);

impl ClientStorage for ClientSlot {
    type Error = ();

    fn save_session(&mut self, session: Session) -> Result<(), Self::Error> {
        self.0 = Some(session);
        Ok(())
    }

    fn load_session(&mut self) -> Result<Option<Session>, Self::Error> {
        Ok(self.0)
    }
}

#[derive(Default)]
struct ServerSlots {
    code: Option<oauth_2_1::AuthorizationGrant>,
    token: Option<Session>,
}

impl ServerStorage for ServerSlots {
    type Error = ();

    fn validate_client(&self, client_id: &str, redirect_uri: &str) -> bool {
        client_id == CLIENT_ID && redirect_uri == REDIRECT_URI
    }

    fn store_grant(
        &mut self,
        grant: oauth_2_1::AuthorizationGrant,
        _now: u64,
    ) -> Result<(), Self::Error> {
        self.code = Some(grant);
        Ok(())
    }

    fn consume_grant(
        &mut self,
        code: &[u8; 16],
    ) -> Result<Option<oauth_2_1::AuthorizationGrant>, Self::Error> {
        if self.code.as_ref().is_some_and(|grant| grant.code() == code) {
            Ok(self.code.take())
        } else {
            Ok(None)
        }
    }

    fn store_token(&mut self, token: TokenRecord, _now: u64) -> Result<(), Self::Error> {
        self.token = Some(token.session());
        Ok(())
    }

    fn is_token_valid(&mut self, token: &[u8; 32], now: u64) -> Result<bool, Self::Error> {
        Ok(self
            .token
            .is_some_and(|session| session.token() == token && now < session.expires_at()))
    }
    fn revoke_token(&mut self, token: &[u8; 32]) -> Result<bool, Self::Error> {
        let matches = self.token.is_some_and(|session| session.token() == token);
        if matches {
            self.token = None;
        }
        Ok(matches)
    }
}

#[test]
fn client_and_server_complete_a_heap_free_pkce_handshake() {
    let clock = FixedClock(1_000);
    let mut client = Client::new(CLIENT_ID, DeterministicRng(0), clock, ClientSlot::default());
    let mut server = Server::new(DeterministicRng(64), clock, ServerSlots::default());

    let started = client.start_authorization().unwrap();
    let request = AuthorizationRequest::new(
        CLIENT_ID,
        REDIRECT_URI,
        *started.challenge(),
        *started.state(),
    );
    let code = server.authorize(request).expect("registered client");
    let verifier = client.take_verifier().expect("pending verifier");
    let token = server
        .exchange_code(CLIENT_ID, &code, &verifier)
        .expect("matching verifier");
    assert!(server.validate_token(&token).unwrap());
    assert!(!server.validate_token(&[0xff; 32]).unwrap());
    assert!(server.revoke_token(&token).unwrap());
    assert!(!server.validate_token(&token).unwrap());
    client
        .complete_authorization(token, 3_600)
        .expect("session persisted");

    assert_eq!(
        client
            .session()
            .expect("storage available")
            .unwrap()
            .token(),
        &token
    );
}
