use oauth_2_1::{
    Client, ClientId, ClientStorage, ConsentDecision, ConsentPolicy, FixedRefreshTokens,
    FixedServerStorage, OAuthApplication, ScopeSet, Server, Session,
};
use rand_core::{CryptoRng, Error as RngError, RngCore};

struct TestRng;

impl RngCore for TestRng {
    fn next_u32(&mut self) -> u32 {
        0
    }

    fn next_u64(&mut self) -> u64 {
        0
    }

    fn fill_bytes(&mut self, bytes: &mut [u8]) {
        bytes.fill(1);
    }

    fn try_fill_bytes(&mut self, bytes: &mut [u8]) -> Result<(), RngError> {
        self.fill_bytes(bytes);
        Ok(())
    }
}

impl CryptoRng for TestRng {}

struct TestClock;

impl oauth_2_1::Clock for TestClock {
    fn now_seconds(&self) -> u64 {
        10
    }
}

struct ReadOnlyConsent;

struct ClientSlot;

impl ClientStorage for ClientSlot {
    type Error = ();

    fn save_session(&mut self, _session: Session) -> Result<(), Self::Error> {
        Ok(())
    }

    fn load_session(&mut self) -> Result<Option<Session>, Self::Error> {
        Ok(None)
    }
}

impl ConsentPolicy for ReadOnlyConsent {
    type Error = ();

    fn decide(
        &mut self,
        _client_id: ClientId,
        requested: ScopeSet,
    ) -> Result<ConsentDecision, Self::Error> {
        if requested.contains("read") {
            Ok(ConsentDecision::Granted(ScopeSet::parse("read").unwrap()))
        } else {
            Ok(ConsentDecision::Denied)
        }
    }
}

#[test]
fn application_wrapper_composes_server_consent_and_refresh_state() {
    let server = Server::new(TestRng, TestClock, FixedServerStorage::<1, 1, 1>::new());
    let client_role = Client::new("device", TestRng, TestClock, ClientSlot);
    let mut app = OAuthApplication::<_, _, _, _, _, 2>::new(client_role, server, ReadOnlyConsent);
    let client = ClientId::new("device").unwrap();
    let requested = ScopeSet::parse("read write").unwrap();

    assert_eq!(
        app.authorize_scopes(client, requested),
        Ok(ScopeSet::parse("read").unwrap())
    );
    let _: &mut FixedRefreshTokens<2> = app.refresh_tokens_mut();
    assert_eq!(app.client_mut().client_id(), "device");
    let _ = app.server_mut();
}
