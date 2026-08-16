use oauth_2_1::ProtocolStatus;

#[test]
fn protocol_status_values_are_stable_on_the_wire() {
    assert_eq!(ProtocolStatus::Success as u8, 0);
    assert_eq!(ProtocolStatus::MalformedRequest as u8, 7);
}
