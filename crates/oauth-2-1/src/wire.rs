//! Bounded framing over `embedded-io-async` transports.
//!
//! Frames use a four-byte header followed by an exact declared payload. Reads and
//! writes tolerate arbitrary fragmentation without allocation. Oversized frames
//! are terminal for the stream because their payload is intentionally not drained;
//! endpoint orchestration must close or reset that transport. TLS, retries, and
//! OAuth payload encoding belong to surrounding layers.
//!
//! ```text
//! byte  0       1       2       3       4 .. 4 + length
//!      +-------+-------+---------------+----------------+
//!      | ver=1 | kind  | length (BE)   | payload        |
//!      +-------+-------+---------------+----------------+
//! ```

use core::convert::Infallible;

use embedded_io_async::{Read, Write};

/// Current frame-header version.
pub const WIRE_VERSION: u8 = 1;
const HEADER_SIZE: usize = 4;

/// Stable message-kind values carried in the wire header.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum WireKind {
    AuthorizationRequest = 1,
    AuthorizationResponse = 2,
    TokenRequest = 3,
    TokenResponse = 4,
}

impl WireKind {
    // Inputs: one untrusted header byte. Outputs: a known kind or absence.
    // Logic: accepts only assigned version-one discriminants.
    const fn from_byte(value: u8) -> Option<Self> {
        match value {
            1 => Some(Self::AuthorizationRequest),
            2 => Some(Self::AuthorizationResponse),
            3 => Some(Self::TokenRequest),
            4 => Some(Self::TokenResponse),
            _ => None,
        }
    }
}

/// Framing failures with the transport's native error preserved.
#[derive(Debug, Eq, PartialEq)]
pub enum WireError<E = Infallible> {
    Io(E),
    UnexpectedEof,
    WriteZero,
    InvalidReadCount { count: usize, remaining: usize },
    InvalidWriteCount { count: usize, remaining: usize },
    UnsupportedVersion(u8),
    UnknownKind(u8),
    PayloadTooLarge { length: usize, capacity: usize },
}

/// One owned frame with compile-time payload capacity `N` bytes.
#[derive(Debug, Eq, PartialEq)]
pub struct Frame<const N: usize> {
    kind: WireKind,
    length: u16,
    payload: [u8; N],
}

impl<const N: usize> Frame<N> {
    /// Inputs: a known message kind and borrowed payload.
    /// Outputs: an owned frame or exact length/capacity details.
    /// Logic: rejects lengths above both `N` and the 16-bit wire limit, then copies occupied bytes.
    ///
    /// # Errors
    /// Returns `PayloadTooLarge` when the inclusive capacity is exceeded.
    pub fn new(kind: WireKind, payload: &[u8]) -> Result<Self, WireError> {
        let capacity = N.min(usize::from(u16::MAX));
        if payload.len() > capacity {
            return Err(WireError::PayloadTooLarge {
                length: payload.len(),
                capacity,
            });
        }
        let mut owned = [0_u8; N];
        owned[..payload.len()].copy_from_slice(payload);
        let length = u16::try_from(payload.len()).map_err(|_| WireError::PayloadTooLarge {
            length: payload.len(),
            capacity,
        })?;
        Ok(Self {
            kind,
            length,
            payload: owned,
        })
    }

    /// Inputs: shared frame access. Outputs: the validated message kind.
    /// Logic: returns the typed header field.
    #[must_use]
    pub const fn kind(&self) -> WireKind {
        self.kind
    }

    /// Inputs: shared frame access. Outputs: occupied payload bytes only.
    /// Logic: slices using the validated 16-bit length.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        &self.payload[..usize::from(self.length)]
    }
}

impl<const N: usize> Drop for Frame<N> {
    // Inputs: exclusive frame access during destruction. Outputs: payload overwritten.
    // Logic: clears the entire capacity because token/verifier payloads are sensitive.
    fn drop(&mut self) {
        self.payload.fill(0);
        self.length = 0;
    }
}

/// Inputs: exclusive async writer access and a validated frame.
///
/// Outputs: flushed completion or a typed transport/progress error.
/// Logic: writes header and payload fully, accepting partial writes without allocation.
///
/// # Errors
/// Returns `Io` unchanged or `WriteZero` if a non-empty write makes no progress.
pub async fn write_frame<W, const N: usize>(
    writer: &mut W,
    frame: &Frame<N>,
) -> Result<(), WireError<W::Error>>
where
    W: Write,
{
    let header = [
        WIRE_VERSION,
        frame.kind as u8,
        frame.length.to_be_bytes()[0],
        frame.length.to_be_bytes()[1],
    ];
    write_all(writer, &header).await?;
    write_all(writer, frame.payload()).await?;
    writer.flush().await.map_err(WireError::Io)
}

/// Inputs: exclusive async reader access and compile-time payload capacity `N`.
///
/// Outputs: one complete owned frame or a typed header/length/transport error.
/// Logic: reads exact header/payload bytes across fragments and validates before payload access.
///
/// # Errors
/// Returns `UnexpectedEof`, `UnsupportedVersion`, `UnknownKind`,
/// `PayloadTooLarge`, or the transport error unchanged in `Io`.
pub async fn read_frame<R, const N: usize>(reader: &mut R) -> Result<Frame<N>, WireError<R::Error>>
where
    R: Read,
{
    let mut header = [0_u8; HEADER_SIZE];
    read_full(reader, &mut header).await?;
    if header[0] != WIRE_VERSION {
        return Err(WireError::UnsupportedVersion(header[0]));
    }
    let kind = WireKind::from_byte(header[1]).ok_or(WireError::UnknownKind(header[1]))?;
    let wire_length = u16::from_be_bytes([header[2], header[3]]);
    let length = usize::from(wire_length);
    if length > N {
        return Err(WireError::PayloadTooLarge {
            length,
            capacity: N,
        });
    }
    let mut payload = [0_u8; N];
    read_full(reader, &mut payload[..length]).await?;
    Ok(Frame {
        kind,
        length: wire_length,
        payload,
    })
}

// Inputs: exclusive reader access and remaining destination bytes.
// Outputs: exact completion, EOF, or the native I/O error.
// Logic: loops while each read advances; zero with bytes remaining is terminal EOF.
async fn read_full<R: Read>(
    reader: &mut R,
    mut output: &mut [u8],
) -> Result<(), WireError<R::Error>> {
    while !output.is_empty() {
        match reader.read(output).await.map_err(WireError::Io)? {
            0 => return Err(WireError::UnexpectedEof),
            count if count <= output.len() => output = &mut output[count..],
            count => {
                return Err(WireError::InvalidReadCount {
                    count,
                    remaining: output.len(),
                })
            }
        }
    }
    Ok(())
}

// Inputs: exclusive writer access and remaining source bytes.
// Outputs: full completion, no-progress error, or the native I/O error.
// Logic: loops while each write advances and never assumes a full-buffer write.
async fn write_all<W: Write>(writer: &mut W, mut input: &[u8]) -> Result<(), WireError<W::Error>> {
    while !input.is_empty() {
        match writer.write(input).await.map_err(WireError::Io)? {
            0 => return Err(WireError::WriteZero),
            count if count <= input.len() => input = &input[count..],
            count => {
                return Err(WireError::InvalidWriteCount {
                    count,
                    remaining: input.len(),
                })
            }
        }
    }
    Ok(())
}
