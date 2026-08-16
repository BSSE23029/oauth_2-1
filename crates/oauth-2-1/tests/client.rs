use core::num::NonZeroU32;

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
    let started = client.start_authorization().unwrap();
    assert_eq!(started.state(), &[0; 16]);
    assert!(client.take_verifier().is_some());
    assert!(client.take_verifier().is_none());
    assert_eq!(
        client.complete_authorization([7; 32], 1),
        Err(ClientError::ClockOverflow)
    );
}

#[test]
fn client_rejects_mismatched_state_and_consumes_pending_secrets() {
    let mut client = Client::new("node", ZeroRng, ClockAt(0), Slot);
    let started = client.start_authorization().unwrap();
    let mut wrong_state = *started.state();
    wrong_state[0] ^= 1;

    assert!(client
        .verify_state_and_take_verifier(&wrong_state)
        .is_none());
    assert!(client.take_verifier().is_none());
}

#[test]
fn client_reports_hardware_entropy_failure() {
    let mut client = Client::new("node", FailingRng, ClockAt(0), Slot);
    assert_eq!(client.start_authorization(), Err(ClientError::Entropy));
    assert!(client.take_verifier().is_none());
}
