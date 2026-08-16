use oauth_2_1::{ClientId, MAX_CLIENT_ID_LEN};

#[test]
fn client_identifier_enforces_both_capacity_boundaries() {
    assert!(ClientId::new("").is_none());

    let exact = "x".repeat(MAX_CLIENT_ID_LEN);
    assert_eq!(ClientId::new(&exact).unwrap().as_str(), exact);

    let oversized = "x".repeat(MAX_CLIENT_ID_LEN + 1);
    assert!(ClientId::new(&oversized).is_none());
}
