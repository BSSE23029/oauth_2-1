//! Async role orchestration joining state machines, payload codecs, and framed I/O.
//!
//! Each function performs one request/response phase and uses only statically
//! bounded frames. Server failures are encoded as stable public status values while
//! the local caller retains its typed storage error. TLS, retries, cancellation
//! policy, and watchdog scheduling remain deployment responsibilities.

mod response;

use embedded_io_async::{Read, Write};
use rand_core::{CryptoRng, RngCore};

use crate::{
    decode_authorization, decode_token_request, encode_authorization, encode_token_request,
    read_frame, write_frame, AuthorizationRequest, Client, ClientError, ClientStorage, Clock,
    MessageError, Server, ServerError, ServerStorage, WireError, WireKind,
    ACCESS_TOKEN_TTL_SECONDS, MAX_MESSAGE_SIZE,
};

use response::{decode_response, send_response, server_status};

/// Stable status byte sent in authorization and token responses.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum ProtocolStatus {
    Success = 0,
    InvalidClient = 1,
    InvalidCode = 2,
    ExpiredCode = 3,
    PkceMismatch = 4,
    ClockFailure = 5,
    ServerFailure = 6,
    MalformedRequest = 7,
}

impl ProtocolStatus {
    // Inputs: untrusted response byte. Outputs: assigned status or absence.
    // Logic: accepts only version-one status discriminants.
    pub(super) const fn from_byte(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Success),
            1 => Some(Self::InvalidClient),
            2 => Some(Self::InvalidCode),
            3 => Some(Self::ExpiredCode),
            4 => Some(Self::PkceMismatch),
            5 => Some(Self::ClockFailure),
            6 => Some(Self::ServerFailure),
            7 => Some(Self::MalformedRequest),
            _ => None,
        }
    }
}

/// Client-side phase failures preserving I/O and persistence details locally.
#[derive(Debug, Eq, PartialEq)]
pub enum ClientFlowError<IoError, StorageError> {
    Wire(WireError<IoError>),
    Message(MessageError),
    Remote(ProtocolStatus),
    MissingVerifier,
    StateMismatch,
    Client(ClientError<StorageError>),
}

/// Server-side phase failures after any representable response is written.
#[derive(Debug, Eq, PartialEq)]
pub enum ServerFlowError<IoError, StorageError> {
    Wire(WireError<IoError>),
    Message(MessageError),
    Server(ServerError<StorageError>),
}

/// Inputs: exclusive client/writer access and borrowed redirect URI.
///
/// Outputs: one flushed authorization request or a typed message/I/O error.
/// Logic: creates fresh PKCE state, encodes bounded fields, then writes across fragments.
///
/// # Errors
/// Returns `Message` for invalid text bounds or `Wire` for transport failure.
pub async fn begin_client_authorization<R, C, S, W>(
    client: &mut Client<'_, R, C, S>,
    redirect_uri: &str,
    writer: &mut W,
) -> Result<(), ClientFlowError<W::Error, S::Error>>
where
    R: RngCore + CryptoRng,
    C: Clock,
    S: ClientStorage,
    W: Write,
{
    let started = client
        .start_authorization()
        .map_err(ClientFlowError::Client)?;
    let request = AuthorizationRequest::new(
        client.client_id(),
        redirect_uri,
        *started.challenge(),
        *started.state(),
    );
    let frame = encode_authorization(request).map_err(ClientFlowError::Message)?;
    write_frame(writer, &frame)
        .await
        .map_err(ClientFlowError::Wire)
}

/// Inputs: exclusive client duplex access after an authorization response.
///
/// Outputs: one flushed token request or a typed remote/local error.
/// Logic: validates the response, consumes the verifier once, encodes it, and clears its local copy.
///
/// # Errors
/// Returns wire/message/remote errors or `MissingVerifier` for invalid local state.
pub async fn continue_client_authorization<R, C, S, IO>(
    client: &mut Client<'_, R, C, S>,
    io: &mut IO,
) -> Result<(), ClientFlowError<IO::Error, S::Error>>
where
    R: RngCore + CryptoRng,
    C: Clock,
    S: ClientStorage,
    IO: Read + Write,
{
    let frame = read_frame::<_, MAX_MESSAGE_SIZE>(io)
        .await
        .map_err(ClientFlowError::Wire)?;
    let authorization = match decode_response::<32, _, _>(&frame, WireKind::AuthorizationResponse) {
        Ok(authorization) => authorization,
        Err(ClientFlowError::Remote(status)) => {
            client.discard_verifier();
            return Err(ClientFlowError::Remote(status));
        }
        Err(other) => return Err(other),
    };
    let mut code = [0_u8; 16];
    code.copy_from_slice(&authorization[..16]);
    let mut state = [0_u8; 16];
    state.copy_from_slice(&authorization[16..]);
    let mut verifier = client
        .verify_state_and_take_verifier(&state)
        .ok_or(ClientFlowError::StateMismatch)?;
    state.fill(0);
    let request = encode_token_request(client.client_id(), &code, &verifier)
        .map_err(ClientFlowError::Message)?;
    verifier.fill(0);
    write_frame(io, &request)
        .await
        .map_err(ClientFlowError::Wire)
}

/// Inputs: exclusive client/reader access after a token response.
///
/// Outputs: persisted session completion or a typed remote/local error.
/// Logic: validates the token response and stores it with the shared one-hour lifetime.
///
/// # Errors
/// Returns wire/message/remote errors or wraps client clock/storage failures.
pub async fn finish_client_authorization<R, C, S, IO>(
    client: &mut Client<'_, R, C, S>,
    reader: &mut IO,
) -> Result<(), ClientFlowError<IO::Error, S::Error>>
where
    R: RngCore + CryptoRng,
    C: Clock,
    S: ClientStorage,
    IO: Read,
{
    let frame = read_frame::<_, MAX_MESSAGE_SIZE>(reader)
        .await
        .map_err(ClientFlowError::Wire)?;
    let token = decode_response::<32, _, _>(&frame, WireKind::TokenResponse)?;
    client
        .complete_authorization(token, ACCESS_TOKEN_TTL_SECONDS)
        .map_err(ClientFlowError::Client)
}

/// Inputs: exclusive server duplex access for one authorization request.
///
/// Outputs: flushed success response or a typed local failure after an error response.
/// Logic: reads/decodes, applies server policy, and returns only stable status details remotely.
///
/// # Errors
/// Returns wire/message errors or the server's typed policy/storage error.
pub async fn serve_authorization<R, C, S, IO>(
    server: &mut Server<R, C, S>,
    io: &mut IO,
) -> Result<(), ServerFlowError<IO::Error, S::Error>>
where
    R: RngCore + CryptoRng,
    C: Clock,
    S: ServerStorage,
    IO: Read + Write,
{
    let frame = read_frame::<_, MAX_MESSAGE_SIZE>(io)
        .await
        .map_err(ServerFlowError::Wire)?;
    let message = match decode_authorization(&frame) {
        Ok(message) => message,
        Err(error) => {
            send_response(
                io,
                WireKind::AuthorizationResponse,
                ProtocolStatus::MalformedRequest,
                &[],
            )
            .await?;
            return Err(ServerFlowError::Message(error));
        }
    };
    match server.authorize(message.as_request()) {
        Ok(code) => {
            let mut response = [0_u8; 32];
            response[..16].copy_from_slice(&code);
            response[16..].copy_from_slice(message.state());
            send_response(
                io,
                WireKind::AuthorizationResponse,
                ProtocolStatus::Success,
                &response,
            )
            .await
        }
        Err(error) => {
            send_response(
                io,
                WireKind::AuthorizationResponse,
                server_status(&error),
                &[],
            )
            .await?;
            Err(ServerFlowError::Server(error))
        }
    }
}

/// Inputs: exclusive server duplex access for one token request.
///
/// Outputs: flushed success response or a typed local failure after an error response.
/// Logic: reads/decodes, atomically exchanges the code, and sends stable remote status.
///
/// # Errors
/// Returns wire/message errors or the server's typed exchange/storage error.
pub async fn serve_token<R, C, S, IO>(
    server: &mut Server<R, C, S>,
    io: &mut IO,
) -> Result<(), ServerFlowError<IO::Error, S::Error>>
where
    R: RngCore + CryptoRng,
    C: Clock,
    S: ServerStorage,
    IO: Read + Write,
{
    let frame = read_frame::<_, MAX_MESSAGE_SIZE>(io)
        .await
        .map_err(ServerFlowError::Wire)?;
    let message = match decode_token_request(&frame) {
        Ok(message) => message,
        Err(error) => {
            send_response(
                io,
                WireKind::TokenResponse,
                ProtocolStatus::MalformedRequest,
                &[],
            )
            .await?;
            return Err(ServerFlowError::Message(error));
        }
    };
    match server.exchange_code(message.client_id(), message.code(), message.verifier()) {
        Ok(token) => {
            send_response(io, WireKind::TokenResponse, ProtocolStatus::Success, &token).await
        }
        Err(error) => {
            send_response(io, WireKind::TokenResponse, server_status(&error), &[]).await?;
            Err(ServerFlowError::Server(error))
        }
    }
}
