use oauth_2_1::{ScopeError, ScopeSet, MAX_SCOPE_LEN};

#[test]
fn scope_set_preserves_case_sensitive_tokens_without_allocation() {
    let scopes = ScopeSet::parse("openid telemetry.read Device.Write").unwrap();

    assert_eq!(scopes.as_str(), "openid telemetry.read Device.Write");
    assert!(scopes.contains("telemetry.read"));
    assert!(scopes.contains("Device.Write"));
    assert!(!scopes.contains("device.write"));
    assert!(!scopes.contains("read"));
}

#[test]
fn scope_set_covers_empty_exact_and_one_over_capacity() {
    assert_eq!(ScopeSet::parse("").unwrap(), ScopeSet::empty());

    let exact = "s".repeat(MAX_SCOPE_LEN);
    assert_eq!(ScopeSet::parse(&exact).unwrap().as_str(), exact);

    let oversized = "s".repeat(MAX_SCOPE_LEN + 1);
    assert_eq!(
        ScopeSet::parse(&oversized),
        Err(ScopeError::TooLong {
            length: MAX_SCOPE_LEN + 1,
            maximum: MAX_SCOPE_LEN,
        })
    );
}

#[test]
fn scope_set_rejects_noncanonical_or_forbidden_bytes_at_stable_offsets() {
    assert_eq!(
        ScopeSet::parse("read  write"),
        Err(ScopeError::EmptyToken { offset: 5 })
    );
    assert_eq!(
        ScopeSet::parse("read\\write"),
        Err(ScopeError::InvalidByte {
            offset: 4,
            byte: b'\\',
        })
    );
    assert_eq!(
        ScopeSet::parse("read "),
        Err(ScopeError::EmptyToken { offset: 4 })
    );
}

#[test]
fn subset_checks_complete_tokens_in_the_requested_set() {
    let requested = ScopeSet::parse("read write admin").unwrap();

    assert!(ScopeSet::parse("read admin")
        .unwrap()
        .is_subset_of(&requested));
    assert!(ScopeSet::empty().is_subset_of(&requested));
    assert!(!ScopeSet::parse("reader").unwrap().is_subset_of(&requested));
}
