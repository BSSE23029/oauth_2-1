//! Allocation-free HTTP metadata validation and form decoding.
//!
//! Token and revocation endpoints accept form-encoded POST bodies only after a
//! transport adapter attests authenticated confidentiality. Decoded values use
//! caller-owned buffers and duplicate parameters fail closed. HTTP parsing,
//! socket ownership, certificates, and TLS cryptography are deliberate adapter
//! responsibilities rather than hidden dependencies of this protocol module.

/// OAuth token and revocation request media type.
pub const APPLICATION_FORM_URLENCODED: &str = "application/x-www-form-urlencoded";

/// HTTP methods relevant to OAuth endpoints.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HttpMethod {
    Get,
    Post,
}

/// Standards-facing endpoint whose request metadata is being checked.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HttpEndpoint {
    Authorization,
    Token,
    Revocation,
}

/// Security property established by the concrete transport adapter.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChannelSecurity {
    Insecure,
    AuthenticatedConfidential,
}

/// TLS or equivalent channel boundary supplied by the executable application.
pub trait SecureTransport {
    /// Inputs: shared access to an already-established transport channel.
    /// Outputs: the security property established for the current peer/session.
    /// Logic: adapters report success only after peer authentication and encryption.
    fn channel_security(&self) -> ChannelSecurity;
}

/// Stable HTTP request-policy failures.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HttpError {
    InsecureTransport,
    MethodNotAllowed,
    UnsupportedContentType,
}

/// Stable form decoder failures; byte offsets refer to the complete body.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FormError {
    EmptyPair { offset: usize },
    MissingEquals { offset: usize },
    InvalidPercentEncoding { offset: usize },
    InvalidUtf8,
    OutputTooSmall { required: usize, available: usize },
    DuplicateParameter,
}

/// Inputs: endpoint, method, optional media type, and established transport adapter.
///
/// Outputs: success only when the endpoint's mandatory HTTP/TLS properties hold.
/// Logic: checks channel security first, then endpoint-specific method and media type.
///
/// # Errors
/// Returns the first stable transport, method, or content-type policy failure.
pub fn validate_http_endpoint<T: SecureTransport>(
    endpoint: HttpEndpoint,
    method: HttpMethod,
    content_type: Option<&str>,
    transport: &T,
) -> Result<(), HttpError> {
    if transport.channel_security() != ChannelSecurity::AuthenticatedConfidential {
        return Err(HttpError::InsecureTransport);
    }
    match endpoint {
        HttpEndpoint::Authorization if method == HttpMethod::Get => Ok(()),
        HttpEndpoint::Authorization => Err(HttpError::MethodNotAllowed),
        HttpEndpoint::Token | HttpEndpoint::Revocation if method != HttpMethod::Post => {
            Err(HttpError::MethodNotAllowed)
        }
        HttpEndpoint::Token | HttpEndpoint::Revocation
            if !content_type.is_some_and(is_form_content_type) =>
        {
            Err(HttpError::UnsupportedContentType)
        }
        HttpEndpoint::Token | HttpEndpoint::Revocation => Ok(()),
    }
}

/// Inputs: one complete form body, an ASCII parameter name, and caller-owned output.
///
/// Outputs: decoded UTF-8 value, absence, or a stable syntax/capacity failure.
/// Logic: scans every pair, rejects duplicates, and decodes only the selected value.
///
/// # Errors
/// Returns the first malformed body offset, duplicate, UTF-8, or output-budget error.
pub fn decode_form_value<'a>(
    body: &[u8],
    name: &str,
    output: &'a mut [u8],
) -> Result<Option<&'a str>, FormError> {
    let mut found = false;
    let mut written = 0;
    let mut pair_start = 0;
    while pair_start < body.len() {
        let relative_end = body[pair_start..]
            .iter()
            .position(|byte| *byte == b'&')
            .unwrap_or(body.len() - pair_start);
        let pair_end = pair_start + relative_end;
        if pair_end == pair_start {
            return Err(FormError::EmptyPair { offset: pair_start });
        }
        let pair = &body[pair_start..pair_end];
        let equals = pair
            .iter()
            .position(|byte| *byte == b'=')
            .ok_or(FormError::MissingEquals { offset: pair_start })?;
        if decoded_equals(&pair[..equals], name.as_bytes(), pair_start)? {
            if found {
                return Err(FormError::DuplicateParameter);
            }
            written = decode_component(&pair[equals + 1..], output, pair_start + equals + 1)?;
            found = true;
        }
        pair_start = pair_end.saturating_add(1);
    }
    if !found {
        return Ok(None);
    }
    core::str::from_utf8(&output[..written])
        .map(Some)
        .map_err(|_| FormError::InvalidUtf8)
}

/// Inputs: a media type value with optional parameters.
/// Outputs: whether its base media type is the OAuth form type.
/// Logic: trims ASCII whitespace and compares the base type case-insensitively.
fn is_form_content_type(value: &str) -> bool {
    value.split(';').next().is_some_and(|base| {
        base.trim()
            .eq_ignore_ascii_case(APPLICATION_FORM_URLENCODED)
    })
}

/// Inputs: encoded key, expected decoded key, and its body offset.
/// Outputs: exact decoded equality or a percent-syntax failure.
/// Logic: streams decoded bytes without temporary storage.
fn decoded_equals(encoded: &[u8], expected: &[u8], base: usize) -> Result<bool, FormError> {
    let mut source = 0;
    let mut target = 0;
    while source < encoded.len() {
        let (byte, consumed) = decode_byte(encoded, source, base)?;
        if expected.get(target) != Some(&byte) {
            return Ok(false);
        }
        source += consumed;
        target += 1;
    }
    Ok(target == expected.len())
}

/// Inputs: encoded value, destination slice, and body offset.
/// Outputs: decoded byte count or the first syntax/capacity failure.
/// Logic: computes required size first, then performs a bounded second-pass copy.
fn decode_component(encoded: &[u8], output: &mut [u8], base: usize) -> Result<usize, FormError> {
    let required = decoded_length(encoded, base)?;
    if required > output.len() {
        return Err(FormError::OutputTooSmall {
            required,
            available: output.len(),
        });
    }
    let mut source = 0;
    let mut target = 0;
    while source < encoded.len() {
        let (byte, consumed) = decode_byte(encoded, source, base)?;
        output[target] = byte;
        source += consumed;
        target += 1;
    }
    Ok(target)
}

/// Inputs: encoded component and body offset.
/// Outputs: decoded size or invalid percent offset.
/// Logic: validates every percent triplet while counting decoded octets.
fn decoded_length(encoded: &[u8], base: usize) -> Result<usize, FormError> {
    let mut source = 0;
    let mut length = 0;
    while source < encoded.len() {
        let (_, consumed) = decode_byte(encoded, source, base)?;
        source += consumed;
        length += 1;
    }
    Ok(length)
}

/// Inputs: encoded component, current offset, and its whole-body base offset.
/// Outputs: one form-decoded byte and consumed source length.
/// Logic: maps plus to space and validates percent-encoded hexadecimal pairs.
fn decode_byte(encoded: &[u8], offset: usize, base: usize) -> Result<(u8, usize), FormError> {
    match encoded[offset] {
        b'+' => Ok((b' ', 1)),
        b'%' => {
            let high = encoded.get(offset + 1).and_then(|byte| hex(*byte));
            let low = encoded.get(offset + 2).and_then(|byte| hex(*byte));
            match (high, low) {
                (Some(high), Some(low)) => Ok(((high << 4) | low, 3)),
                _ => Err(FormError::InvalidPercentEncoding {
                    offset: base + offset,
                }),
            }
        }
        byte => Ok((byte, 1)),
    }
}

/// Inputs: one ASCII byte. Outputs: its hexadecimal nibble, if valid.
/// Logic: handles decimal and either alphabetic case without locale rules.
const fn hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}
