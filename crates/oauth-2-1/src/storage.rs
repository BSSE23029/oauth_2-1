//! Power-loss-tolerant client-session persistence over generic nonvolatile storage.
//!
//! Two fixed 56-byte records alternate. A commit byte is written last, so a
//! failed replacement leaves the previous record readable. The checksum detects
//! accidental corruption; it is not authentication or encryption. Wear leveling,
//! confidentiality, and device-specific flash alignment remain adapter concerns.

use embedded_storage::{ReadStorage, Storage};

use crate::{ClientStorage, Session};

const RECORD_SIZE: usize = 56;
const RECORD_SIZE_U32: u32 = 56;
const COMMITTED: u8 = 0xa5;
const VERSION: u8 = 1;
const CHECKSUM_END: usize = 48;

/// Required contiguous storage capacity for two session records, in bytes.
pub const SESSION_REGION_SIZE: usize = RECORD_SIZE * 2;

/// Stable adapter failures, preserving the underlying storage error.
#[derive(Debug, Eq, PartialEq)]
pub enum SessionSlotError<E> {
    /// The configured region extends beyond the storage device.
    OutOfBounds,
    /// No later generation can be represented without ambiguous ordering.
    GenerationExhausted,
    /// The storage implementation rejected a read or write.
    Storage(E),
}

/// A two-record persistent client session at compile-time byte offset `OFFSET`.
pub struct PersistentSessionSlot<M, const OFFSET: u32> {
    storage: M,
}

impl<M, const OFFSET: u32> PersistentSessionSlot<M, OFFSET> {
    /// Inputs: owned storage implementing the adapter's required traits.
    /// Outputs: an adapter bound to the `SESSION_REGION_SIZE` bytes at `OFFSET`.
    /// Logic: stores the device without performing eager I/O.
    #[must_use]
    pub const fn new(storage: M) -> Self {
        Self { storage }
    }

    /// Inputs: shared adapter access.
    /// Outputs: shared access to the underlying device for diagnostics.
    /// Logic: exposes no mutation and performs no I/O.
    #[must_use]
    pub const fn storage(&self) -> &M {
        &self.storage
    }

    /// Inputs: exclusive adapter access.
    /// Outputs: exclusive access to the device for platform configuration.
    /// Logic: preserves ownership inside the adapter.
    pub const fn storage_mut(&mut self) -> &mut M {
        &mut self.storage
    }

    /// Inputs: owned adapter.
    /// Outputs: the underlying storage device.
    /// Logic: transfers ownership without additional reads or writes.
    pub fn into_inner(self) -> M {
        self.storage
    }
}

impl<M, const OFFSET: u32> PersistentSessionSlot<M, OFFSET>
where
    M: ReadStorage,
{
    // Inputs: exclusive device access and record index 0 or 1.
    // Outputs: a valid generation/session pair, absence, or a device error.
    // Logic: reads one record then checks commit, version, checksum, and fields.
    fn read_record(&mut self, index: u32) -> Result<Option<(u32, Session)>, M::Error> {
        let mut bytes = [0_u8; RECORD_SIZE];
        self.storage
            .read(OFFSET + index * RECORD_SIZE_U32, &mut bytes)?;
        if bytes[0] != COMMITTED || bytes[1] != VERSION {
            return Ok(None);
        }
        let stored_checksum = u32::from_le_bytes(bytes[48..52].try_into().unwrap());
        if checksum(&bytes[1..CHECKSUM_END]) != stored_checksum {
            return Ok(None);
        }
        let generation = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
        let mut token = [0_u8; 32];
        token.copy_from_slice(&bytes[8..40]);
        let expires_at = u64::from_le_bytes(bytes[40..48].try_into().unwrap());
        Ok(Some((generation, Session::new(token, expires_at))))
    }

    // Inputs: shared device access. Outputs: whether the configured region fits.
    // Logic: checked-adds the byte offset and compares the exclusive end to capacity.
    fn region_fits(&self) -> bool {
        OFFSET.checked_add(RECORD_SIZE_U32).is_some()
            && usize::try_from(OFFSET)
                .ok()
                .and_then(|start| start.checked_add(SESSION_REGION_SIZE))
                .is_some_and(|end| end <= self.storage.capacity())
    }
}

impl<M, const OFFSET: u32> ClientStorage for PersistentSessionSlot<M, OFFSET>
where
    M: Storage,
{
    type Error = SessionSlotError<M::Error>;

    /// Inputs: exclusive adapter access and one fixed-size session.
    /// Outputs: success after the commit marker, or a stable capacity/generation/device error.
    /// Logic: writes the inactive record body and commits it last, retaining the older record on failure.
    fn save_session(&mut self, session: Session) -> Result<(), Self::Error> {
        if !self.region_fits() {
            return Err(SessionSlotError::OutOfBounds);
        }
        let first = self.read_record(0).map_err(SessionSlotError::Storage)?;
        let second = self.read_record(1).map_err(SessionSlotError::Storage)?;
        let (target, generation) = next_target(first, second)?;
        let mut bytes = encode(session, generation);
        let address = OFFSET + target * RECORD_SIZE_U32;
        self.storage
            .write(address, &[0])
            .map_err(SessionSlotError::Storage)?;
        self.storage
            .write(address + 1, &bytes[1..])
            .map_err(SessionSlotError::Storage)?;
        bytes[0] = COMMITTED;
        self.storage
            .write(address, &bytes[..1])
            .map_err(SessionSlotError::Storage)
    }

    /// Inputs: exclusive adapter access.
    /// Outputs: newest valid session, absence, or a stable capacity/device error.
    /// Logic: validates both records independently and selects the greatest generation.
    fn load_session(&mut self) -> Result<Option<Session>, Self::Error> {
        if !self.region_fits() {
            return Err(SessionSlotError::OutOfBounds);
        }
        let first = self.read_record(0).map_err(SessionSlotError::Storage)?;
        let second = self.read_record(1).map_err(SessionSlotError::Storage)?;
        Ok(match (first, second) {
            (None, None) => None,
            (Some((_, session)), None) | (None, Some((_, session))) => Some(session),
            (Some((a, first)), Some((b, second))) => Some(if a >= b { first } else { second }),
        })
    }
}

// Inputs: two independently validated records. Outputs: target index and next generation.
// Logic: chooses the missing/older record and rejects generation overflow.
fn next_target<E>(
    first: Option<(u32, Session)>,
    second: Option<(u32, Session)>,
) -> Result<(u32, u32), SessionSlotError<E>> {
    let (target, latest) = match (first, second) {
        (None, None) => return Ok((0, 0)),
        (Some((generation, _)), None) => (1, generation),
        (None, Some((generation, _))) => (0, generation),
        (Some((a, _)), Some((b, _))) if a >= b => (1, a),
        (Some(_), Some((b, _))) => (0, b),
    };
    latest
        .checked_add(1)
        .map(|generation| (target, generation))
        .ok_or(SessionSlotError::GenerationExhausted)
}

// Inputs: session and generation. Outputs: an uncommitted 56-byte record.
// Logic: serializes little-endian fields and checksums all versioned payload bytes.
fn encode(session: Session, generation: u32) -> [u8; RECORD_SIZE] {
    let mut bytes = [0_u8; RECORD_SIZE];
    bytes[1] = VERSION;
    bytes[4..8].copy_from_slice(&generation.to_le_bytes());
    bytes[8..40].copy_from_slice(session.token());
    bytes[40..48].copy_from_slice(&session.expires_at().to_le_bytes());
    let sum = checksum(&bytes[1..CHECKSUM_END]);
    bytes[48..52].copy_from_slice(&sum.to_le_bytes());
    bytes
}

// Inputs: bounded serialized bytes. Outputs: deterministic 32-bit corruption check.
// Logic: applies FNV-1a without tables, allocation, or data-dependent memory access.
fn checksum(bytes: &[u8]) -> u32 {
    bytes.iter().fold(0x811c_9dc5, |hash, byte| {
        (hash ^ u32::from(*byte)).wrapping_mul(0x0100_0193)
    })
}
