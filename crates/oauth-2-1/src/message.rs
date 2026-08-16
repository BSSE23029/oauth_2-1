//! Allocation-free OAuth payload encoding above the generic frame layer.
//!
//! Authorization requests own bounded client and redirect identifiers after
//! decoding; token requests contain exact-size code and verifier arrays. This
//! module validates bytes but performs no registration policy, I/O, or state
//! transitions.
//!
//! ```text
//! AuthorizationRequest payload (maximum 237 bytes)
//! +------------+--------------+-----------+--------------+---------------+
//! | client len | redirect len | client ID | redirect URI | challenge[43] | state[16] |
//! | u8         | u8           | 1..64     | 1..128       | exact         | exact     |
//! +------------+--------------+-----------+--------------+---------------+-----------+
//! ```

use crate::{
    AuthorizationCode, AuthorizationRequest, AuthorizationState, ClientId, Frame, PkceChallenge,
    PkceVerifier, RedirectUri, WireKind, MAX_CLIENT_ID_LEN, MAX_REDIRECT_URI_LEN,
};

/// Maximum payload capacity required by any currently defined message.
pub const MAX_MESSAGE_SIZE: usize = 2 + MAX_CLIENT_ID_LEN + MAX_REDIRECT_URI_LEN + 43 + 16;
const TOKEN_REQUEST_FIXED_SIZE: usize = 1 + 16 + 43;

/// Stable validation failures for OAuth payloads.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MessageError {
    WrongKind {
        expected: WireKind,
        actual: WireKind,
    },
    Truncated,
    TrailingBytes,
    InvalidUtf8,
    InvalidClientId,
    InvalidRedirectUri,
    PayloadTooLarge,
    UnknownStatus(u8),
}

/// Owned, bounded authorization request decoded from an untrusted frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuthorizationMessage {
    client_id: ClientId,
    redirect_uri: RedirectUri,
    challenge: PkceChallenge,
    state: AuthorizationState,
}

impl AuthorizationMessage {
    /// Inputs: shared decoded-message access. Outputs: exact client identifier.
    /// Logic: returns a validated UTF-8 view.
    #[must_use]
    pub fn client_id(&self) -> &str {
        self.client_id.as_str()
    }

    /// Inputs: shared decoded-message access. Outputs: exact redirect URI.
    /// Logic: returns a validated UTF-8 view.
    #[must_use]
    pub fn redirect_uri(&self) -> &str {
        self.redirect_uri.as_str()
    }

    /// Inputs: shared decoded-message access. Outputs: exact PKCE challenge.
    /// Logic: returns a borrow of the fixed array.
    #[must_use]
    pub const fn challenge(&self) -> &PkceChallenge {
        &self.challenge
    }

    /// Inputs: shared decoded-message access. Outputs: exact anti-forgery state.
    /// Logic: returns a borrow of the fixed array for response echoing.
    #[must_use]
    pub const fn state(&self) -> &AuthorizationState {
        &self.state
    }

    /// Inputs: shared owned-message access.
    /// Outputs: a zero-copy core request borrowing this message.
    /// Logic: projects validated fields without changing policy state.
    #[must_use]
    pub fn as_request(&self) -> AuthorizationRequest<'_> {
        AuthorizationRequest::new(
            self.client_id(),
            self.redirect_uri(),
            self.challenge,
            self.state,
        )
    }
}

/// Owned token-exchange request decoded from an untrusted frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TokenRequestMessage {
    client_id: ClientId,
    code: AuthorizationCode,
    verifier: PkceVerifier,
}

impl TokenRequestMessage {
    /// Inputs: shared decoded-message access. Outputs: exact client identifier.
    /// Logic: returns a validated UTF-8 view used for code ownership binding.
    #[must_use]
    pub fn client_id(&self) -> &str {
        self.client_id.as_str()
    }

    /// Inputs: shared decoded-message access. Outputs: exact authorization code.
    /// Logic: returns a borrow of the fixed array.
    #[must_use]
    pub const fn code(&self) -> &AuthorizationCode {
        &self.code
    }

    /// Inputs: shared decoded-message access. Outputs: exact PKCE verifier.
    /// Logic: returns a borrow of the fixed array.
    #[must_use]
    pub const fn verifier(&self) -> &PkceVerifier {
        &self.verifier
    }
}

/// Inputs: a borrowed core authorization request.
///
/// Outputs: a bounded authorization-request frame or a stable text/capacity error.
/// Logic: validates both text bounds and serializes lengths, bytes, then challenge.
///
/// # Errors
/// Returns the exact invalid field, or `PayloadTooLarge` if framing bounds diverge.
pub fn encode_authorization(
    request: AuthorizationRequest<'_>,
) -> Result<Frame<MAX_MESSAGE_SIZE>, MessageError> {
    let client_id = ClientId::new(request.client_id).ok_or(MessageError::InvalidClientId)?;
    let redirect_uri =
        RedirectUri::new(request.redirect_uri).ok_or(MessageError::InvalidRedirectUri)?;
    let client = client_id.as_str().as_bytes();
    let redirect = redirect_uri.as_str().as_bytes();
    let mut payload = [0_u8; MAX_MESSAGE_SIZE];
    payload[0] = u8::try_from(client.len()).map_err(|_| MessageError::InvalidClientId)?;
    payload[1] = u8::try_from(redirect.len()).map_err(|_| MessageError::InvalidRedirectUri)?;
    let redirect_start = 2 + client.len();
    let challenge_start = redirect_start + redirect.len();
    payload[2..redirect_start].copy_from_slice(client);
    payload[redirect_start..challenge_start].copy_from_slice(redirect);
    let state_start = challenge_start + 43;
    payload[challenge_start..state_start].copy_from_slice(&request.challenge);
    payload[state_start..state_start + 16].copy_from_slice(&request.state);
    Frame::new(WireKind::AuthorizationRequest, &payload[..state_start + 16])
        .map_err(|_| MessageError::PayloadTooLarge)
}

/// Inputs: a validated frame with `MAX_MESSAGE_SIZE` capacity.
///
/// Outputs: an owned authorization message or stable malformed-input details.
/// Logic: checks kind, exact derived length, UTF-8, and bounded text fields before copying.
///
/// # Errors
/// Returns wrong-kind, truncation/trailing, UTF-8, or field-bound errors.
pub fn decode_authorization(
    frame: &Frame<MAX_MESSAGE_SIZE>,
) -> Result<AuthorizationMessage, MessageError> {
    require_kind(frame, WireKind::AuthorizationRequest)?;
    let payload = frame.payload();
    if payload.len() < 2 {
        return Err(MessageError::Truncated);
    }
    let client_len = usize::from(payload[0]);
    let redirect_len = usize::from(payload[1]);
    let expected = 2 + client_len + redirect_len + 43 + 16;
    match payload.len().cmp(&expected) {
        core::cmp::Ordering::Less => return Err(MessageError::Truncated),
        core::cmp::Ordering::Greater => return Err(MessageError::TrailingBytes),
        core::cmp::Ordering::Equal => {}
    }
    let redirect_start = 2 + client_len;
    let challenge_start = redirect_start + redirect_len;
    let client_text =
        core::str::from_utf8(&payload[2..redirect_start]).map_err(|_| MessageError::InvalidUtf8)?;
    let redirect_text = core::str::from_utf8(&payload[redirect_start..challenge_start])
        .map_err(|_| MessageError::InvalidUtf8)?;
    let client_id = ClientId::new(client_text).ok_or(MessageError::InvalidClientId)?;
    let redirect_uri = RedirectUri::new(redirect_text).ok_or(MessageError::InvalidRedirectUri)?;
    let mut challenge = [0_u8; 43];
    challenge.copy_from_slice(&payload[challenge_start..challenge_start + 43]);
    let mut state = [0_u8; 16];
    state.copy_from_slice(&payload[challenge_start + 43..]);
    Ok(AuthorizationMessage {
        client_id,
        redirect_uri,
        challenge,
        state,
    })
}

/// Inputs: client identifier plus exact authorization code and PKCE verifier arrays.
/// Outputs: a bounded token-request frame.
/// Logic: serializes the code followed immediately by the verifier.
///
/// # Errors
/// Returns `PayloadTooLarge` only if future framing capacity changes incompatibly.
pub fn encode_token_request(
    client_id: &str,
    code: &AuthorizationCode,
    verifier: &PkceVerifier,
) -> Result<Frame<MAX_MESSAGE_SIZE>, MessageError> {
    let client_id = ClientId::new(client_id).ok_or(MessageError::InvalidClientId)?;
    let client = client_id.as_str().as_bytes();
    let mut payload = [0_u8; 1 + MAX_CLIENT_ID_LEN + 16 + 43];
    payload[0] = u8::try_from(client.len()).map_err(|_| MessageError::InvalidClientId)?;
    let code_start = 1 + client.len();
    let verifier_start = code_start + 16;
    payload[1..code_start].copy_from_slice(client);
    payload[code_start..verifier_start].copy_from_slice(code);
    payload[verifier_start..verifier_start + 43].copy_from_slice(verifier);
    Frame::new(WireKind::TokenRequest, &payload[..verifier_start + 43])
        .map_err(|_| MessageError::PayloadTooLarge)
}

/// Inputs: a validated frame with `MAX_MESSAGE_SIZE` capacity.
///
/// Outputs: exact owned code/verifier values or stable malformed-input details.
/// Logic: validates kind, derived length, client ID, and exact code/verifier bytes.
///
/// # Errors
/// Returns wrong-kind, truncation, or trailing-byte errors.
pub fn decode_token_request(
    frame: &Frame<MAX_MESSAGE_SIZE>,
) -> Result<TokenRequestMessage, MessageError> {
    require_kind(frame, WireKind::TokenRequest)?;
    let Some(client_len) = frame.payload().first().copied().map(usize::from) else {
        return Err(MessageError::Truncated);
    };
    let expected = TOKEN_REQUEST_FIXED_SIZE + client_len;
    match frame.payload().len().cmp(&expected) {
        core::cmp::Ordering::Less => return Err(MessageError::Truncated),
        core::cmp::Ordering::Greater => return Err(MessageError::TrailingBytes),
        core::cmp::Ordering::Equal => {}
    }
    let code_start = 1 + client_len;
    let verifier_start = code_start + 16;
    let client_text = core::str::from_utf8(&frame.payload()[1..code_start])
        .map_err(|_| MessageError::InvalidUtf8)?;
    let client_id = ClientId::new(client_text).ok_or(MessageError::InvalidClientId)?;
    let mut code = [0_u8; 16];
    code.copy_from_slice(&frame.payload()[code_start..verifier_start]);
    let mut verifier = [0_u8; 43];
    verifier.copy_from_slice(&frame.payload()[verifier_start..]);
    Ok(TokenRequestMessage {
        client_id,
        code,
        verifier,
    })
}

// Inputs: frame and required kind. Outputs: unit or exact expected/actual kinds.
// Logic: performs a typed discriminant comparison before payload interpretation.
fn require_kind(frame: &Frame<MAX_MESSAGE_SIZE>, expected: WireKind) -> Result<(), MessageError> {
    if frame.kind() == expected {
        Ok(())
    } else {
        Err(MessageError::WrongKind {
            expected,
            actual: frame.kind(),
        })
    }
}
