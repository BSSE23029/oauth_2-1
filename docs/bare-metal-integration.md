# Bare-Metal Integration

## Composition root

The reusable caller is `OAuthApplication<R, C, S, P, REFRESH_RECORDS>`. Construct
it once after the target HAL has established clocks, a healthy hardware RNG,
protected storage, networking, TLS trust, and the watchdog.

```rust,ignore
let client = oauth_2_1::Client::new(
    "device-id",
    client_hardware_rng,
    client_clock,
    client_storage,
);
let server = oauth_2_1::Server::new(server_hardware_rng, server_clock, server_storage);
let mut oauth = oauth_2_1::OAuthApplication::<_, _, _, _, _, 16>::new(
    client,
    server,
    board_consent,
);
```

The ignored fragment is intentionally target-neutral: the four adapter values
must be concrete board types. Deterministic RNGs, timestamps used as seeds, and
fixed secrets are test fixtures only and must not appear in firmware.

## Cortex-M entry crate

Use `#![no_std]`, `#![no_main]`, `#[cortex_m_rt::entry]`, and an explicit panic
crate such as `panic-halt` or `panic-rtt-target`. Take PAC peripherals once,
enable power and clocks in vendor order, run TRNG health initialization, then
construct the application. Refresh the watchdog in every long polling loop and
around potentially fragmented network operations.

## RISC-V entry crate

Use the equivalent target runtime entry (commonly `#[riscv_rt::entry]`) and panic
policy. Keep trap/interrupt-owned state behind atomics, `critical-section`, RTIC,
or Embassy primitives. Do not place the application in bare `static mut`.

Xtensa/ESP32 follows the same ownership model with its selected bare-metal HAL
and runtime. Runtime crates belong to the board binary's `Cargo.toml`, not this
portable library.

## Target dependency shape

Every board dependency should disable default features unless the selected HAL
documents a required exception:

```toml
[dependencies]
oauth-2-1 = { path = "../oauth-2-1", default-features = false }
embedded-hal = { version = "1", default-features = false }
embedded-io-async = { version = "0.7", default-features = false }
critical-section = { version = "1", default-features = false }
panic-halt = { version = "1", default-features = false }
```

Add exactly one target runtime, PAC, HAL, network stack, and TLS engine chosen for
the board. The binary owns their feature selection and memory linker script.
