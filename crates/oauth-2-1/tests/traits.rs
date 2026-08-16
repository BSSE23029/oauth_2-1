use oauth_2_1::Clock;

struct Tick;

impl Clock for Tick {
    fn now_seconds(&self) -> u64 {
        42
    }
}

#[test]
fn clock_boundary_is_platform_supplied() {
    assert_eq!(Tick.now_seconds(), 42);
}
