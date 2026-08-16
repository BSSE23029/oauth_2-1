use oauth_2_1::{
    decode_authorization, decode_token_request, encode_authorization, encode_token_request,
    AuthorizationRequest, MessageError, PkceEngine, WireKind, MAX_CLIENT_ID_LEN, MAX_MESSAGE_SIZE,
    MAX_REDIRECT_URI_LEN,
};

#[test]
fn authorization_message_round_trips_at_exact_text_limits() {
    let client = "c".repeat(MAX_CLIENT_ID_LEN);
    let redirect = "r".repeat(MAX_REDIRECT_URI_LEN);
    let (_, challenge) = PkceEngine::create(&[1; 32]);
    let state = [9; 16];
    let request = AuthorizationRequest::new(&client, &redirect, challenge, state);

    let frame = encode_authorization(request).unwrap();
    assert_eq!(frame.payload().len(), MAX_MESSAGE_SIZE);
    let decoded = decode_authorization(&frame).unwrap();
    assert_eq!(decoded.client_id(), client);
    assert_eq!(decoded.redirect_uri(), redirect);
    assert_eq!(decoded.challenge(), &challenge);
    assert_eq!(decoded.state(), &state);
}

#[test]
fn authorization_message_rejects_first_over_limit_and_malformed_payload() {
    let redirect = "r".repeat(MAX_REDIRECT_URI_LEN + 1);
    let (_, challenge) = PkceEngine::create(&[2; 32]);
    assert_eq!(
        encode_authorization(AuthorizationRequest::new(
            "client", &redirect, challenge, [0; 16],
        )),
        Err(MessageError::InvalidRedirectUri)
    );

    let malformed =
        oauth_2_1::Frame::<MAX_MESSAGE_SIZE>::new(WireKind::AuthorizationRequest, &[6, 2, b'a'])
            .unwrap();
    assert_eq!(
        decode_authorization(&malformed),
        Err(MessageError::Truncated)
    );
}

#[test]
fn token_request_round_trips_and_rejects_the_wrong_kind() {
    let (verifier, _) = PkceEngine::create(&[3; 32]);
    let code = [7; 16];
    let frame = encode_token_request("client", &code, &verifier).unwrap();
    let decoded = decode_token_request(&frame).unwrap();
    assert_eq!(decoded.client_id(), "client");
    assert_eq!(decoded.code(), &code);
    assert_eq!(decoded.verifier(), &verifier);

    let wrong =
        oauth_2_1::Frame::<MAX_MESSAGE_SIZE>::new(WireKind::AuthorizationResponse, frame.payload())
            .unwrap();
    assert_eq!(
        decode_token_request(&wrong),
        Err(MessageError::WrongKind {
            expected: WireKind::TokenRequest,
            actual: WireKind::AuthorizationResponse,
        })
    );
}
