//! Response serialization shared by client and server flow phases.
//!
//! Success values have exact compile-time sizes; failures contain only one stable
//! status byte. Local storage errors are deliberately collapsed before crossing
//! the wire. Request parsing and role state transitions are non-goals.

use embedded_io_async::Write;

use super::{ClientFlowError, ProtocolStatus, ServerFlowError};
use crate::{write_frame, Frame, MessageError, ServerError, WireKind, MAX_MESSAGE_SIZE};

// Inputs: response frame, required kind, and exact success length.
// Outputs: copied success bytes or typed message/remote failure.
// Logic: validates kind/status and requires exact status-only or success payload lengths.
pub(super) fn decode_response<const N: usize, E, S>(
    frame: &Frame<MAX_MESSAGE_SIZE>,
    expected: WireKind,
) -> Result<[u8; N], ClientFlowError<E, S>> {
    if frame.kind() != expected {
        return Err(ClientFlowError::Message(MessageError::WrongKind {
            expected,
            actual: frame.kind(),
        }));
    }
    let Some(status_byte) = frame.payload().first().copied() else {
        return Err(ClientFlowError::Message(MessageError::Truncated));
    };
    let status = ProtocolStatus::from_byte(status_byte).ok_or(ClientFlowError::Message(
        MessageError::UnknownStatus(status_byte),
    ))?;
    let expected_len = if status == ProtocolStatus::Success {
        N + 1
    } else {
        1
    };
    match frame.payload().len().cmp(&expected_len) {
        core::cmp::Ordering::Less => return Err(ClientFlowError::Message(MessageError::Truncated)),
        core::cmp::Ordering::Greater => {
            return Err(ClientFlowError::Message(MessageError::TrailingBytes));
        }
        core::cmp::Ordering::Equal => {}
    }
    if status != ProtocolStatus::Success {
        return Err(ClientFlowError::Remote(status));
    }
    let mut value = [0_u8; N];
    value.copy_from_slice(&frame.payload()[1..]);
    Ok(value)
}

// Inputs: server error reference. Outputs: stable non-sensitive remote status.
// Logic: collapses storage details while preserving actionable protocol categories.
pub(super) const fn server_status<E>(error: &ServerError<E>) -> ProtocolStatus {
    match error {
        ServerError::InvalidClient | ServerError::ClientMismatch | ServerError::ClientIdTooLong => {
            ProtocolStatus::InvalidClient
        }
        ServerError::InvalidCode => ProtocolStatus::InvalidCode,
        ServerError::ExpiredCode => ProtocolStatus::ExpiredCode,
        ServerError::PkceMismatch => ProtocolStatus::PkceMismatch,
        ServerError::ClockOverflow => ProtocolStatus::ClockFailure,
        ServerError::Entropy | ServerError::Storage(_) => ProtocolStatus::ServerFailure,
    }
}

// Inputs: duplex, response kind/status, and zero to 32 value bytes.
// Outputs: flushed response or wire/message error.
// Logic: serializes one status byte plus optional bounded value into a cleared frame.
pub(super) async fn send_response<IO, S>(
    io: &mut IO,
    kind: WireKind,
    status: ProtocolStatus,
    value: &[u8],
) -> Result<(), ServerFlowError<IO::Error, S>>
where
    IO: Write,
{
    let mut payload = [0_u8; 33];
    payload[0] = status as u8;
    let Some(destination) = payload.get_mut(1..1 + value.len()) else {
        return Err(ServerFlowError::Message(MessageError::PayloadTooLarge));
    };
    destination.copy_from_slice(value);
    let frame: Frame<MAX_MESSAGE_SIZE> = Frame::new(kind, &payload[..=value.len()])
        .map_err(|_| ServerFlowError::Message(MessageError::PayloadTooLarge))?;
    write_frame(io, &frame).await.map_err(ServerFlowError::Wire)
}
