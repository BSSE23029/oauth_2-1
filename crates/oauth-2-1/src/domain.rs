//! Fixed-capacity OAuth domain values shared by both roles.
//!
//! Every owned value has compile-time storage. Client identifiers are UTF-8 and
//! at most 64 bytes; protocol secrets use exact-size arrays. This module performs
//! no I/O, persistence, authorization policy, or dynamic allocation.

/// Maximum encoded client identifier length, in bytes, inclusive.
pub const MAX_CLIENT_ID_LEN: usize = 64;
/// Maximum redirect URI length, in UTF-8 bytes, inclusive.
pub const MAX_REDIRECT_URI_LEN: usize = 128;
/// Entropy-bearing authorization code bytes.
pub type AuthorizationCode = [u8; 16];
/// Client-generated anti-forgery nonce echoed in the authorization response.
pub type AuthorizationState = [u8; 16];
/// PKCE S256 verifier bytes after base64url encoding.
pub type PkceVerifier = [u8; 43];
/// PKCE S256 challenge bytes after base64url encoding.
pub type PkceChallenge = [u8; 43];
/// Opaque bearer-token bytes.
pub type Token = [u8; 32];

/// A validated, fixed-capacity client identifier.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ClientId {
    bytes: [u8; MAX_CLIENT_ID_LEN],
    len: usize,
}

impl ClientId {
    /// Inputs: a borrowed UTF-8 identifier between 1 and 64 bytes inclusive.
    /// Outputs: an owned identifier, or `None` when the bound is violated.
    /// Logic: copies only the occupied bytes into fixed-capacity storage.
    #[must_use]
    pub fn new(value: &str) -> Option<Self> {
        if value.is_empty() || value.len() > MAX_CLIENT_ID_LEN {
            return None;
        }
        let mut bytes = [0_u8; MAX_CLIENT_ID_LEN];
        bytes[..value.len()].copy_from_slice(value.as_bytes());
        Some(Self {
            bytes,
            len: value.len(),
        })
    }

    /// Inputs: shared access to a previously validated identifier.
    /// Outputs: its exact UTF-8 string without trailing capacity bytes.
    /// Logic: relies on construction copying bytes from a valid `str`.
    ///
    /// # Panics
    /// This cannot panic for values produced by `ClientId::new`; construction
    /// copies only a complete, valid UTF-8 string and the type exposes no mutation.
    #[must_use]
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.bytes[..self.len])
            .expect("ClientId construction preserves UTF-8")
    }
}

/// A validated, fixed-capacity redirect URI.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RedirectUri {
    bytes: [u8; MAX_REDIRECT_URI_LEN],
    len: usize,
}

impl RedirectUri {
    /// Inputs: a borrowed UTF-8 URI between 1 and 128 bytes inclusive.
    /// Outputs: an owned URI, or `None` when the bound is violated.
    /// Logic: copies only occupied bytes; URI syntax and registration are server policy.
    #[must_use]
    pub fn new(value: &str) -> Option<Self> {
        if value.is_empty() || value.len() > MAX_REDIRECT_URI_LEN {
            return None;
        }
        let mut bytes = [0_u8; MAX_REDIRECT_URI_LEN];
        bytes[..value.len()].copy_from_slice(value.as_bytes());
        Some(Self {
            bytes,
            len: value.len(),
        })
    }

    /// Inputs: shared access to a validated URI.
    /// Outputs: its exact UTF-8 string without unused capacity.
    /// Logic: relies on construction copying a complete `str`.
    ///
    /// # Panics
    /// This cannot panic for values produced by `RedirectUri::new` because the
    /// type exposes no mutation and construction preserves UTF-8.
    #[must_use]
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.bytes[..self.len])
            .expect("RedirectUri construction preserves UTF-8")
    }
}

/// Borrowed inputs accepted by the authorization endpoint.
#[derive(Clone, Copy)]
pub struct AuthorizationRequest<'a> {
    pub(crate) client_id: &'a str,
    pub(crate) redirect_uri: &'a str,
    pub(crate) challenge: PkceChallenge,
    pub(crate) state: AuthorizationState,
}

impl<'a> AuthorizationRequest<'a> {
    /// Inputs: borrowed identifiers, S256 challenge, and anti-forgery state.
    /// Outputs: a zero-copy request valid for the lifetime of both strings.
    /// Logic: defers registration and length policy to `Server::authorize`.
    #[must_use]
    pub const fn new(
        client_id: &'a str,
        redirect_uri: &'a str,
        challenge: PkceChallenge,
        state: AuthorizationState,
    ) -> Self {
        Self {
            client_id,
            redirect_uri,
            challenge,
            state,
        }
    }
}

/// Single-use authorization state persisted by a server backend.
#[derive(Clone, Copy)]
pub struct AuthorizationGrant {
    code: AuthorizationCode,
    challenge: PkceChallenge,
    client_id: ClientId,
    expires_at: u64,
}

impl AuthorizationGrant {
    /// Inputs: exact protocol values and an absolute expiry in seconds.
    /// Outputs: one immutable, fixed-size grant record.
    /// Logic: groups state that storage must consume atomically.
    #[must_use]
    pub const fn new(
        code: AuthorizationCode,
        challenge: PkceChallenge,
        client_id: ClientId,
        expires_at: u64,
    ) -> Self {
        Self {
            code,
            challenge,
            client_id,
            expires_at,
        }
    }

    /// Inputs: shared grant access. Outputs: its exact code. Logic: returns a borrow.
    #[must_use]
    pub const fn code(&self) -> &AuthorizationCode {
        &self.code
    }

    /// Inputs: shared grant access. Outputs: its challenge. Logic: returns a borrow.
    #[must_use]
    pub const fn challenge(&self) -> &PkceChallenge {
        &self.challenge
    }

    /// Inputs: shared grant access. Outputs: its client identifier. Logic: returns a copy.
    #[must_use]
    pub const fn client_id(&self) -> ClientId {
        self.client_id
    }

    /// Inputs: shared grant access. Outputs: absolute expiry seconds. Logic: reads metadata.
    #[must_use]
    pub const fn expires_at(&self) -> u64 {
        self.expires_at
    }
}

/// Persistable bearer-token session.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Session {
    token: Token,
    expires_at: u64,
}

/// Server-side token metadata retaining the client that owns a session.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TokenRecord {
    session: Session,
    client_id: ClientId,
}

impl TokenRecord {
    /// Inputs: an issued session and validated owning client identifier.
    /// Outputs: one fixed-size server token record.
    /// Logic: preserves ownership metadata for later resource policy.
    #[must_use]
    pub const fn new(session: Session, client_id: ClientId) -> Self {
        Self { session, client_id }
    }

    /// Inputs: shared record access. Outputs: exact session. Logic: returns a copy.
    #[must_use]
    pub const fn session(&self) -> Session {
        self.session
    }

    /// Inputs: shared record access. Outputs: owning client ID. Logic: returns a copy.
    #[must_use]
    pub const fn client_id(&self) -> ClientId {
        self.client_id
    }
}

impl Session {
    /// Inputs: an opaque token and absolute expiry seconds.
    /// Outputs: a fixed-size session. Logic: preserves values without interpretation.
    #[must_use]
    pub const fn new(token: Token, expires_at: u64) -> Self {
        Self { token, expires_at }
    }

    /// Inputs: shared session access. Outputs: exact token bytes. Logic: returns a borrow.
    #[must_use]
    pub const fn token(&self) -> &Token {
        &self.token
    }

    /// Inputs: shared session access. Outputs: absolute expiry seconds. Logic: reads metadata.
    #[must_use]
    pub const fn expires_at(&self) -> u64 {
        self.expires_at
    }
}
