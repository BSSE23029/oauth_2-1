use core::{
    future::Future,
    task::{Context, Poll, Waker},
};

use embedded_io_async::{ErrorKind, ErrorType, Read, Write};
use oauth_2_1::{
    begin_client_authorization, continue_client_authorization, finish_client_authorization,
    serve_authorization, serve_token, AuthorizationGrant, Client, ClientFlowError, ClientStorage,
    Clock, ProtocolStatus, Server, ServerError, ServerStorage, Session, TokenRecord,
};
use rand_core::{CryptoRng, Error as RngError, RngCore};

#[path = "flow/response.rs"]
mod response_tests;

const CLIENT_ID: &str = "node";
const REDIRECT: &str = "coap://node/callback";

#[derive(Clone, Copy)]
struct ClockAt(u64);
impl Clock for ClockAt {
    fn now_seconds(&self) -> u64 {
        self.0
    }
}

struct CounterRng(u8);
impl RngCore for CounterRng {
    fn next_u32(&mut self) -> u32 {
        let mut value = [0; 4];
        self.fill_bytes(&mut value);
        u32::from_le_bytes(value)
    }
    fn next_u64(&mut self) -> u64 {
        let mut value = [0; 8];
        self.fill_bytes(&mut value);
        u64::from_le_bytes(value)
    }
    fn fill_bytes(&mut self, bytes: &mut [u8]) {
        for byte in bytes {
            *byte = self.0;
            self.0 = self.0.wrapping_add(1);
        }
    }
    fn try_fill_bytes(&mut self, bytes: &mut [u8]) -> Result<(), RngError> {
        self.fill_bytes(bytes);
        Ok(())
    }
}
impl CryptoRng for CounterRng {}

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
    grant: Option<AuthorizationGrant>,
    token: Option<Session>,
}
impl ServerStorage for ServerSlots {
    type Error = ();
    fn validate_client(&self, client_id: &str, redirect_uri: &str) -> bool {
        client_id == CLIENT_ID && redirect_uri == REDIRECT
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
                .is_some_and(|grant| grant.code() == code)
            {
                self.grant.take()
            } else {
                None
            },
        )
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

struct Duplex<'a> {
    input: &'a [u8],
    output: [u8; 256],
    used: usize,
    chunk: usize,
}
impl<'a> Duplex<'a> {
    // Inputs: borrowed input and fragment size. Outputs: empty bounded duplex.
    // Logic: retains input and initializes fixed output storage.
    const fn new(input: &'a [u8], chunk: usize) -> Self {
        Self {
            input,
            output: [0; 256],
            used: 0,
            chunk,
        }
    }
    // Inputs: shared duplex access. Outputs: occupied output bytes. Logic: excludes unused capacity.
    fn written(&self) -> &[u8] {
        &self.output[..self.used]
    }
}
impl ErrorType for Duplex<'_> {
    type Error = ErrorKind;
}
impl Read for Duplex<'_> {
    // Inputs: destination and input state. Outputs: fragmented bytes or EOF.
    // Logic: consumes at most `chunk` bytes per call.
    async fn read(&mut self, bytes: &mut [u8]) -> Result<usize, Self::Error> {
        let count = bytes.len().min(self.chunk).min(self.input.len());
        bytes[..count].copy_from_slice(&self.input[..count]);
        self.input = &self.input[count..];
        Ok(count)
    }
}
impl Write for Duplex<'_> {
    // Inputs: source bytes and output state. Outputs: partial progress or capacity error.
    // Logic: appends at most `chunk` bytes without allocation.
    async fn write(&mut self, bytes: &[u8]) -> Result<usize, Self::Error> {
        if self.used == self.output.len() && !bytes.is_empty() {
            return Err(ErrorKind::WriteZero);
        }
        let count = bytes
            .len()
            .min(self.chunk)
            .min(self.output.len() - self.used);
        self.output[self.used..self.used + count].copy_from_slice(&bytes[..count]);
        self.used += count;
        Ok(count)
    }
    // Inputs: exclusive duplex access. Outputs: completion. Logic: memory has no pending data.
    async fn flush(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }
}

// Inputs: immediately-progressing future. Outputs: completed value.
// Logic: polls with a no-op waker; fixture I/O never yields `Pending`.
fn run<F: Future>(future: F) -> F::Output {
    let mut future = core::pin::pin!(future);
    let mut context = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(value) = future.as_mut().poll(&mut context) {
            return value;
        }
    }
}

#[test]
fn fragmented_async_transport_completes_the_dual_role_flow() {
    let clock = ClockAt(1_000);
    let mut client = Client::new(CLIENT_ID, CounterRng(0), clock, ClientSlot::default());
    let mut server = Server::new(CounterRng(64), clock, ServerSlots::default());

    let mut auth_request = Duplex::new(&[], 3);
    run(begin_client_authorization(
        &mut client,
        REDIRECT,
        &mut auth_request,
    ))
    .unwrap();
    let mut auth_response = Duplex::new(auth_request.written(), 2);
    run(serve_authorization(&mut server, &mut auth_response)).unwrap();
    let mut token_request = Duplex::new(auth_response.written(), 1);
    run(continue_client_authorization(
        &mut client,
        &mut token_request,
    ))
    .unwrap();
    let mut token_response = Duplex::new(token_request.written(), 4);
    run(serve_token(&mut server, &mut token_response)).unwrap();
    let mut final_input = Duplex::new(token_response.written(), 2);
    run(finish_client_authorization(&mut client, &mut final_input)).unwrap();

    let session = client.session().unwrap().unwrap();
    assert_eq!(session.expires_at(), 4_600);
}

#[test]
fn client_receives_a_typed_remote_rejection() {
    let clock = ClockAt(1_000);
    let mut client = Client::new("unknown", CounterRng(0), clock, ClientSlot::default());
    let mut server = Server::new(CounterRng(64), clock, ServerSlots::default());
    let mut request = Duplex::new(&[], 8);
    run(begin_client_authorization(
        &mut client,
        REDIRECT,
        &mut request,
    ))
    .unwrap();
    let mut response = Duplex::new(request.written(), 8);
    assert_eq!(
        run(serve_authorization(&mut server, &mut response)),
        Err(oauth_2_1::ServerFlowError::Server(
            ServerError::InvalidClient
        ))
    );
    let mut client_io = Duplex::new(response.written(), 8);
    assert_eq!(
        run(continue_client_authorization(&mut client, &mut client_io)),
        Err(ClientFlowError::Remote(ProtocolStatus::InvalidClient))
    );
    assert!(client.take_verifier().is_none());
}

#[test]
fn client_rejects_a_tampered_authorization_state() {
    let clock = ClockAt(1_000);
    let mut client = Client::new(CLIENT_ID, CounterRng(0), clock, ClientSlot::default());
    let mut server = Server::new(CounterRng(64), clock, ServerSlots::default());
    let mut request = Duplex::new(&[], 8);
    run(begin_client_authorization(
        &mut client,
        REDIRECT,
        &mut request,
    ))
    .unwrap();
    let mut response = Duplex::new(request.written(), 8);
    run(serve_authorization(&mut server, &mut response)).unwrap();
    response.output[21] ^= 1;

    let mut client_io = Duplex::new(response.written(), 8);
    assert_eq!(
        run(continue_client_authorization(&mut client, &mut client_io)),
        Err(ClientFlowError::StateMismatch)
    );
    assert!(client.take_verifier().is_none());
}
