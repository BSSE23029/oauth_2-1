use core::{
    future::Future,
    task::{Context, Poll, Waker},
};

use embedded_io_async::{ErrorKind, ErrorType, Read, Write};
use oauth_2_1::{read_frame, write_frame, Frame, WireError, WireKind};

struct ChunkReader<'a> {
    remaining: &'a [u8],
    chunk: usize,
}

impl ErrorType for ChunkReader<'_> {
    type Error = ErrorKind;
}

impl Read for ChunkReader<'_> {
    // Inputs: destination and fragmented source state. Outputs: bytes read or EOF.
    // Logic: copies at most the configured chunk to exercise partial-read handling.
    async fn read(&mut self, output: &mut [u8]) -> Result<usize, Self::Error> {
        let count = output.len().min(self.chunk).min(self.remaining.len());
        output[..count].copy_from_slice(&self.remaining[..count]);
        self.remaining = &self.remaining[count..];
        Ok(count)
    }
}

struct ChunkWriter {
    bytes: [u8; 32],
    used: usize,
    chunk: usize,
}

struct InvalidReader;
impl ErrorType for InvalidReader {
    type Error = ErrorKind;
}
impl Read for InvalidReader {
    // Inputs: destination buffer. Outputs: deliberately invalid progress.
    // Logic: violates the trait contract to verify defensive boundary handling.
    async fn read(&mut self, output: &mut [u8]) -> Result<usize, Self::Error> {
        Ok(output.len() + 1)
    }
}

struct InvalidWriter;
impl ErrorType for InvalidWriter {
    type Error = ErrorKind;
}
impl Write for InvalidWriter {
    // Inputs: source buffer. Outputs: deliberately invalid progress.
    // Logic: violates the trait contract to verify defensive boundary handling.
    async fn write(&mut self, input: &[u8]) -> Result<usize, Self::Error> {
        Ok(input.len() + 1)
    }
    // Inputs: exclusive access. Outputs: completion. Logic: no buffered state exists.
    async fn flush(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }
}

impl ErrorType for ChunkWriter {
    type Error = ErrorKind;
}

impl Write for ChunkWriter {
    // Inputs: source bytes and bounded destination state. Outputs: partial count or error.
    // Logic: writes no more than one configured chunk and rejects capacity exhaustion.
    async fn write(&mut self, input: &[u8]) -> Result<usize, Self::Error> {
        if self.used == self.bytes.len() && !input.is_empty() {
            return Err(ErrorKind::WriteZero);
        }
        let count = input
            .len()
            .min(self.chunk)
            .min(self.bytes.len() - self.used);
        self.bytes[self.used..self.used + count].copy_from_slice(&input[..count]);
        self.used += count;
        Ok(count)
    }

    // Inputs: exclusive writer access. Outputs: completion. Logic: memory has no pending data.
    async fn flush(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }
}

// Inputs: one immediately-progressing future. Outputs: its completion value.
// Logic: polls with a no-op waker; test transports never return `Pending`.
fn run<F: Future>(future: F) -> F::Output {
    let mut future = core::pin::pin!(future);
    let mut context = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(output) = future.as_mut().poll(&mut context) {
            return output;
        }
    }
}

#[test]
fn frame_round_trips_across_partial_reads_and_writes() {
    let frame = Frame::<8>::new(WireKind::AuthorizationRequest, b"payload").unwrap();
    let mut writer = ChunkWriter {
        bytes: [0; 32],
        used: 0,
        chunk: 2,
    };
    run(write_frame(&mut writer, &frame)).unwrap();
    let mut reader = ChunkReader {
        remaining: &writer.bytes[..writer.used],
        chunk: 1,
    };

    let decoded = run(read_frame::<_, 8>(&mut reader)).unwrap();
    assert_eq!(decoded.kind(), WireKind::AuthorizationRequest);
    assert_eq!(decoded.payload(), b"payload");
}

#[test]
fn frame_rejects_exactly_one_byte_over_capacity() {
    assert_eq!(
        Frame::<8>::new(WireKind::TokenRequest, &[0; 9]),
        Err(WireError::PayloadTooLarge {
            length: 9,
            capacity: 8
        })
    );

    let encoded = [1, WireKind::TokenRequest as u8, 0, 9];
    let mut reader = ChunkReader {
        remaining: &encoded,
        chunk: 4,
    };
    assert_eq!(
        run(read_frame::<_, 8>(&mut reader)),
        Err(WireError::PayloadTooLarge {
            length: 9,
            capacity: 8
        })
    );
}

#[test]
fn frame_rejects_truncated_and_unknown_headers() {
    let mut truncated = ChunkReader {
        remaining: &[1, 1, 0],
        chunk: 3,
    };
    assert_eq!(
        run(read_frame::<_, 8>(&mut truncated)),
        Err(WireError::UnexpectedEof)
    );

    let mut unknown = ChunkReader {
        remaining: &[1, 99, 0, 0],
        chunk: 4,
    };
    assert_eq!(
        run(read_frame::<_, 8>(&mut unknown)),
        Err(WireError::UnknownKind(99))
    );
}

#[test]
fn frame_rejects_impossible_transport_progress_without_panicking() {
    assert_eq!(
        run(read_frame::<_, 8>(&mut InvalidReader)),
        Err(WireError::InvalidReadCount {
            count: 5,
            remaining: 4
        })
    );
    let frame = Frame::<8>::new(WireKind::TokenResponse, &[]).unwrap();
    assert_eq!(
        run(write_frame(&mut InvalidWriter, &frame)),
        Err(WireError::InvalidWriteCount {
            count: 5,
            remaining: 4
        })
    );
}
