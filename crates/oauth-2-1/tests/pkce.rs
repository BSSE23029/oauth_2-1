use oauth_2_1::PkceEngine;

#[test]
fn pkce_matches_rfc_7636_s256_vector_and_rejects_mismatch() {
    let verifier = *b"dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let expected = *b"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    assert!(PkceEngine::verify(&verifier, &expected));

    let mut mismatched = expected;
    mismatched[42] ^= 1;
    assert!(!PkceEngine::verify(&verifier, &mismatched));
}
