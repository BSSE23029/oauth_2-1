//! Bounded OAuth scope values shared by protocol front ends and policy.
//!
//! Scope strings retain their original token order in fixed-capacity storage.
//! Tokens are case-sensitive and separated by one ASCII space; empty tokens and
//! bytes outside the OAuth `scope-token` grammar are rejected. This module does
//! not assign meaning to names, make consent decisions, or perform I/O.

/// Maximum encoded scope value length, in bytes, inclusive.
pub const MAX_SCOPE_LEN: usize = 128;

/// Stable validation failures for externally supplied scope text.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ScopeError {
    /// The encoded value exceeds the fixed storage budget.
    TooLong { length: usize, maximum: usize },
    /// A leading, trailing, or repeated separator creates an empty token.
    EmptyToken { offset: usize },
    /// A byte is outside the RFC 6749 `scope-token` grammar.
    InvalidByte { offset: usize, byte: u8 },
}

/// An owned, allocation-free sequence of case-sensitive OAuth scope tokens.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ScopeSet {
    bytes: [u8; MAX_SCOPE_LEN],
    len: usize,
}

impl ScopeSet {
    /// Inputs: no external values.
    /// Outputs: a scope set containing no requested permissions.
    /// Logic: initializes zero occupied bytes while retaining fixed capacity.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            bytes: [0; MAX_SCOPE_LEN],
            len: 0,
        }
    }

    /// Inputs: a complete form-decoded scope value of at most 128 ASCII bytes.
    /// Outputs: fixed-capacity owned scope text or a stable validation failure.
    /// Logic: enforces single-space separation and the RFC 6749 token byte grammar.
    ///
    /// # Errors
    /// Returns the supplied length limit or the first malformed byte/token offset.
    pub fn parse(value: &str) -> Result<Self, ScopeError> {
        if value.len() > MAX_SCOPE_LEN {
            return Err(ScopeError::TooLong {
                length: value.len(),
                maximum: MAX_SCOPE_LEN,
            });
        }
        if !value.is_empty() {
            validate_tokens(value.as_bytes())?;
        }
        let mut scope = Self::empty();
        scope.bytes[..value.len()].copy_from_slice(value.as_bytes());
        scope.len = value.len();
        Ok(scope)
    }

    /// Inputs: shared access to a validated scope set.
    /// Outputs: the exact canonical scope string without unused capacity.
    /// Logic: construction permits ASCII only, which is always valid UTF-8.
    ///
    /// # Panics
    /// This cannot panic for constructible values because parsing accepts ASCII only
    /// and the type exposes no mutation of its bytes or occupied length.
    #[must_use]
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.bytes[..self.len])
            .expect("ScopeSet construction permits ASCII only")
    }

    /// Inputs: shared scope access and one exact, case-sensitive token candidate.
    /// Outputs: whether a complete stored token equals the candidate.
    /// Logic: scans separator-delimited slices and never accepts substrings.
    #[must_use]
    pub fn contains(&self, token: &str) -> bool {
        !token.is_empty() && self.as_str().split(' ').any(|item| item == token)
    }

    /// Inputs: two validated scope sets.
    /// Outputs: whether every token in `self` occurs completely in `other`.
    /// Logic: performs bounded nested scans without allocation or reordering.
    #[must_use]
    pub fn is_subset_of(&self, other: &Self) -> bool {
        self.len == 0 || self.as_str().split(' ').all(|token| other.contains(token))
    }
}

/// Inputs: non-empty candidate bytes within the storage limit.
/// Outputs: success or the first stable malformed-token offset.
/// Logic: checks separators before the RFC 6749 printable-byte exclusions.
fn validate_tokens(bytes: &[u8]) -> Result<(), ScopeError> {
    for (offset, byte) in bytes.iter().copied().enumerate() {
        if byte == b' ' {
            if offset == 0 || offset + 1 == bytes.len() || bytes[offset - 1] == b' ' {
                return Err(ScopeError::EmptyToken { offset });
            }
        } else if !matches!(byte, 0x21 | 0x23..=0x5b | 0x5d..=0x7e) {
            return Err(ScopeError::InvalidByte { offset, byte });
        }
    }
    Ok(())
}
