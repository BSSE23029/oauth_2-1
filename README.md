# OAuth 2.1 for `no_std` Rust

`oauth-2-1` is an allocation-free protocol core for systems that may act as an
OAuth client, an authorization server, or both. It targets bare-metal firmware
and other constrained Rust environments without coupling protocol state to a
specific MCU, runtime, transport, clock, or storage backend.

The current milestone provides:

- PKCE S256 creation and constant-time verification;
- 128-bit authorization-state generation and constant-time response binding;
- fixed-capacity authorization codes, client identifiers, grants, and tokens;
- generic client and server state machines;
- injected cryptographic entropy and clock traits;
- separate client/server storage contracts;
- atomic, single-use authorization-code semantics;
- fragmented `embedded-io-async` framing and dual-role orchestration.
- const-generic RAM server storage and constant-time resource-token lookup.

This is a protocol library, not a complete authorization product. User consent,
HTTP/CoAP parsing, TLS, token signatures, scopes, refresh tokens, and hardware
adapters are intentionally future layers.

`FixedServerStorage<CLIENTS, GRANTS, TOKENS>` is the default heap-free server
backend. Each budget is independent and enforced at its first rejected boundary.
Deployments needing durability or concurrent writers can implement the same
`ServerStorage` contract with transactional flash or a database.

The framed transport carries bearer credentials and must run inside an
authenticated, confidential channel such as `embedded-tls`; raw UART/TCP usage
without equivalent protection is not secure.

## Build and test

The workspace pins Rust in `rust-toolchain.toml`.

```sh
cargo test --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
RUSTDOCFLAGS='-D warnings' cargo doc --workspace --no-deps
cargo check -p oauth-2-1 --lib --target thumbv7em-none-eabihf
cargo check -p oauth-2-1 --lib --target riscv32imac-unknown-none-elf
```

The library itself is `#![no_std]` and forbids unsafe Rust. Integration tests run
on the host with deterministic adapters; production entropy must come from a
hardware TRNG.

## Dependency policy

All production dependencies disable default features:

```toml
[dependencies]
base64ct = { version = "1.8.0", default-features = false }
embedded-storage = { version = "0.3.1", default-features = false }
embedded-io-async = { version = "0.7.0", default-features = false }
rand_core = { version = "0.6.4", default-features = false }
sha2 = { version = "0.10.9", default-features = false }
subtle = { version = "2.6.1", default-features = false }
```

## Architecture

```text
                       oauth-2-1 no_std core
                 ┌────────────────────────────┐
                 │ bounded domain values      │
                 │ PKCE S256                  │
                 │ expiry and replay policy   │
                 └─────────────┬──────────────┘
                               │
                    ┌──────────┴──────────┐
                    │                     │
              Client<R,C,S>         Server<R,C,S>
                    │                     │
          ClientStorage + Clock   ServerStorage + Clock
                    │                     │
                    └──────── platform adapters ────────
                       TRNG / flash / DB / transport
```

See [docs/architecture.md](docs/architecture.md) for contracts, state
transitions, security invariants, and the platform-adapter roadmap.

## Bare-metal integration

Board crates should own `#![no_std]`, `#![no_main]`, the target runtime entry
point, panic behavior, watchdog servicing, and peripheral initialization. Keeping
those choices outside this library lets the same core compile for Cortex-M,
RISC-V, Xtensa, and native gateway test harnesses.

## License

Licensed under MIT.
