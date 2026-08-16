use oauth_2_1::{Client, ClientError, ClientStorage, Clock, Session};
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

struct Slot;

impl ClientStorage for Slot {
    type Error = ();
    fn save_session(&mut self, _session: Session) -> Result<(), Self::Error> {
        Ok(())
    }
    fn load_session(&mut self) -> Result<Option<Session>, Self::Error> {
        Ok(None)
    }
}

#[test]
fn client_consumes_verifier_and_reports_expiry_overflow() {
    let mut client = Client::new("node", ZeroRng, ClockAt(u64::MAX), Slot);
    client.start_authorization();
    assert!(client.take_verifier().is_some());
    assert!(client.take_verifier().is_none());
    assert_eq!(
        client.complete_authorization([7; 32], 1),
        Err(ClientError::ClockOverflow)
    );
}
