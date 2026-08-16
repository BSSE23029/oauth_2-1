use oauth_2_1::{
    decode_form_value, validate_http_endpoint, ChannelSecurity, FormError, HttpEndpoint, HttpError,
    HttpMethod, SecureTransport, APPLICATION_FORM_URLENCODED,
};

struct Channel(ChannelSecurity);

impl SecureTransport for Channel {
    fn channel_security(&self) -> ChannelSecurity {
        self.0
    }
}

#[test]
fn form_value_decodes_space_and_percent_octets_into_caller_storage() {
    let body = b"grant_type=authorization_code&scope=read+sensor%2Ewrite";
    let mut output = [0_u8; 32];

    assert_eq!(
        decode_form_value(body, "scope", &mut output).unwrap(),
        Some("read sensor.write")
    );
    assert_eq!(
        decode_form_value(body, "missing", &mut output).unwrap(),
        None
    );
}

#[test]
fn form_value_reports_exact_capacity_duplicate_and_malformed_boundaries() {
    let mut exact = [0_u8; 4];
    assert_eq!(
        decode_form_value(b"key=%41BCD", "key", &mut exact).unwrap(),
        Some("ABCD")
    );

    let mut short = [0_u8; 3];
    assert_eq!(
        decode_form_value(b"key=ABCD", "key", &mut short),
        Err(FormError::OutputTooSmall {
            required: 4,
            available: 3,
        })
    );
    assert_eq!(
        decode_form_value(b"key=%GG", "key", &mut exact),
        Err(FormError::InvalidPercentEncoding { offset: 4 })
    );
    assert_eq!(
        decode_form_value(b"key=one&key=two", "key", &mut exact),
        Err(FormError::DuplicateParameter)
    );
}

#[test]
fn token_and_revocation_endpoints_require_secure_form_posts() {
    assert_eq!(
        validate_http_endpoint(
            HttpEndpoint::Token,
            HttpMethod::Post,
            Some(APPLICATION_FORM_URLENCODED),
            &Channel(ChannelSecurity::AuthenticatedConfidential),
        ),
        Ok(())
    );
    assert_eq!(
        validate_http_endpoint(
            HttpEndpoint::Token,
            HttpMethod::Get,
            Some(APPLICATION_FORM_URLENCODED),
            &Channel(ChannelSecurity::AuthenticatedConfidential),
        ),
        Err(HttpError::MethodNotAllowed)
    );
    assert_eq!(
        validate_http_endpoint(
            HttpEndpoint::Revocation,
            HttpMethod::Post,
            Some("application/json"),
            &Channel(ChannelSecurity::AuthenticatedConfidential),
        ),
        Err(HttpError::UnsupportedContentType)
    );
    assert_eq!(
        validate_http_endpoint(
            HttpEndpoint::Authorization,
            HttpMethod::Get,
            None,
            &Channel(ChannelSecurity::Insecure),
        ),
        Err(HttpError::InsecureTransport)
    );
}
