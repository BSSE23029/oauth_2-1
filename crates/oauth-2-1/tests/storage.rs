use embedded_storage::{ReadStorage, Storage};
use oauth_2_1::{ClientStorage, PersistentSessionSlot, Session, SessionSlotError};

const SLOT_BYTES: usize = 112;

#[derive(Debug, Eq, PartialEq)]
struct MemoryError;

struct Memory {
    bytes: [u8; SLOT_BYTES],
    fail_after: Option<usize>,
    writes: usize,
}

impl Memory {
    // Inputs: no parameters. Outputs: erased fixed-capacity test storage.
    // Logic: models EEPROM-like byte writes with optional deterministic failure.
    const fn erased() -> Self {
        Self {
            bytes: [0xff; SLOT_BYTES],
            fail_after: None,
            writes: 0,
        }
    }
}

impl ReadStorage for Memory {
    type Error = MemoryError;

    // Inputs: byte offset and destination. Outputs: copied bytes or bounds error.
    // Logic: performs a checked slice read from deterministic test memory.
    fn read(&mut self, offset: u32, bytes: &mut [u8]) -> Result<(), Self::Error> {
        let start = usize::try_from(offset).map_err(|_| MemoryError)?;
        let source = self
            .bytes
            .get(start..start + bytes.len())
            .ok_or(MemoryError)?;
        bytes.copy_from_slice(source);
        Ok(())
    }

    // Inputs: shared storage access. Outputs: capacity in bytes.
    // Logic: reports the compile-time array length.
    fn capacity(&self) -> usize {
        self.bytes.len()
    }
}

impl Storage for Memory {
    // Inputs: byte offset and source bytes. Outputs: completion or injected failure.
    // Logic: fails at a configured write boundary, otherwise copies the whole slice.
    fn write(&mut self, offset: u32, bytes: &[u8]) -> Result<(), Self::Error> {
        if self.fail_after == Some(self.writes) {
            return Err(MemoryError);
        }
        self.writes += 1;
        let start = usize::try_from(offset).map_err(|_| MemoryError)?;
        let destination = self
            .bytes
            .get_mut(start..start + bytes.len())
            .ok_or(MemoryError)?;
        destination.copy_from_slice(bytes);
        Ok(())
    }
}

struct HugeCapacity;
impl ReadStorage for HugeCapacity {
    type Error = MemoryError;
    // Inputs: ignored offset and destination. Outputs: deterministic device failure.
    // Logic: should remain unreachable when offset arithmetic is validated first.
    fn read(&mut self, _offset: u32, _bytes: &mut [u8]) -> Result<(), Self::Error> {
        Err(MemoryError)
    }
    // Inputs: shared access. Outputs: maximum host capacity.
    // Logic: models a device whose reported capacity does not constrain u32 addressing.
    fn capacity(&self) -> usize {
        usize::MAX
    }
}
impl Storage for HugeCapacity {
    // Inputs: ignored offset and bytes. Outputs: deterministic device failure.
    // Logic: should remain unreachable when offset arithmetic is validated first.
    fn write(&mut self, _offset: u32, _bytes: &[u8]) -> Result<(), Self::Error> {
        Err(MemoryError)
    }
}

#[test]
fn persistent_slot_round_trips_and_replaces_a_session() {
    let memory = Memory::erased();
    let mut slot = PersistentSessionSlot::<_, 0>::new(memory);

    assert_eq!(slot.load_session(), Ok(None));
    slot.save_session(Session::new([1; 32], 100)).unwrap();
    assert_eq!(slot.load_session(), Ok(Some(Session::new([1; 32], 100))));
    slot.save_session(Session::new([2; 32], 200)).unwrap();
    assert_eq!(slot.load_session(), Ok(Some(Session::new([2; 32], 200))));
}

#[test]
fn persistent_slot_preserves_previous_session_when_commit_fails() {
    let memory = Memory::erased();
    let mut slot = PersistentSessionSlot::<_, 0>::new(memory);
    let original = Session::new([3; 32], 300);
    slot.save_session(original).unwrap();

    let next_write = slot.storage().writes;
    slot.storage_mut().fail_after = Some(next_write + 2);
    assert_eq!(
        slot.save_session(Session::new([4; 32], 400)),
        Err(SessionSlotError::Storage(MemoryError))
    );
    assert_eq!(slot.load_session(), Ok(Some(original)));
}

#[test]
fn persistent_slot_rejects_an_out_of_bounds_region() {
    let memory = Memory::erased();
    let mut slot = PersistentSessionSlot::<_, 1>::new(memory);

    assert_eq!(slot.load_session(), Err(SessionSlotError::OutOfBounds));
}

#[test]
fn persistent_slot_treats_a_corrupted_record_as_absent() {
    let memory = Memory::erased();
    let mut slot = PersistentSessionSlot::<_, 0>::new(memory);
    slot.save_session(Session::new([5; 32], 500)).unwrap();
    slot.storage_mut().bytes[8] ^= 1;

    assert_eq!(slot.load_session(), Ok(None));
}

#[test]
fn persistent_slot_rejects_an_unaddressable_second_record() {
    let mut slot = PersistentSessionSlot::<_, { u32::MAX }>::new(HugeCapacity);
    assert_eq!(slot.load_session(), Err(SessionSlotError::OutOfBounds));
}
