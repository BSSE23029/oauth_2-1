<h1><picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/banner-dark.svg">
  <img src=".github/banner-light.svg" alt="oauth-2-1: authorization for devices too small for a heap" width="100%">
</picture></h1>

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25599212.svg)](https://doi.org/10.5281/zenodo.25599212)

**OAuth 2.1-style authorization for microcontrollers: `no_std` Rust, no heap, no `unsafe`.**

Most OAuth libraries expect an operating system, a heap and an HTTP stack. This one expects none of them. It is the protocol core for both sides, client and authorization server, in fixed memory you size at compile time. You bring the random source, clock, storage and secure channel.

## Why it's interesting

- **Runs without an allocator.** Every ID, code, token and message has a fixed maximum size.
- **PKCE done properly.** S256 challenges from 32 random bytes, checked against the RFC 7636 test vector and compared in constant time.
- **Codes work once.** An authorization code is used up before it is checked, so a failed attempt burns it. Codes last 60 seconds.
- **Stolen refresh tokens give themselves away.** Tokens rotate on use, and replaying an old one revokes the whole family.
- **Sessions survive power loss.** The client alternates between two flash records and writes the commit byte last.

## Example

```rust
use oauth_2_1::{AuthorizationRequest, Client, Server};

// Shortened for reading. You provide the random source, clock and storage.
let mut client = Client::new("sensor-node", client_rng, clock, client_storage);
let mut server = Server::new(server_rng, clock, server_storage);

// 1. The client starts and keeps its verifier secret.
let started = client.start_authorization()?;
let request = AuthorizationRequest::new(
    "sensor-node",
    "coap://sensor-node/callback",
    *started.challenge(),
    *started.state(),
);

// 2. The server issues a one-time code, then swaps it for a token.
let code = server.authorize(request)?;
let verifier = client.take_verifier()?;
let token = server.exchange_code("sensor-node", &code, &verifier)?;

// 3. The client stores its session.
client.complete_authorization(token, 3_600)?;
```

[`tests/handshake.rs`](crates/oauth-2-1/tests/handshake.rs) has a complete runnable version. [`tests/flow.rs`](crates/oauth-2-1/tests/flow.rs) runs the same exchange over a fragmented async connection, with the state check included.

## How it fits together

```mermaid
flowchart LR
  C[Client] <-->|small binary frames over your secure channel| S[Server]
  C --> CS[(Flash session)]
  S --> SS[(Fixed-size tables)]
  R[Your RNG and clock] --> C
  R --> S
```

Client and server speak a compact binary protocol over `embedded-io-async`, designed for device-to-device links. For HTTP, the crate has endpoint rules and form decoding to build an adapter on. Scopes, consent and refresh rotation are separate modules, so a small device only pays for what it uses.

| Limit | Size |
|---|---|
| Client ID | 64 bytes |
| Redirect URI | 128 bytes |
| Scope | 128 bytes |
| Largest message | 253 bytes |
| Stored client session | 112 bytes |

## Build and test

```sh
cargo test --workspace --all-targets
```

44 tests run on your computer, no board needed. To check the embedded targets:

```sh
rustup target add thumbv7em-none-eabihf riscv32imac-unknown-none-elf
cargo check -p oauth-2-1 --lib --target thumbv7em-none-eabihf
cargo check -p oauth-2-1 --lib --target riscv32imac-unknown-none-elf
```

## Security

Messages carry credentials, so always run them inside an authenticated, encrypted channel such as `embedded-tls`, and use a hardware random source.

## Learn more

- [Architecture](docs/architecture.md)
- [Bare-metal integration](docs/bare-metal-integration.md)
- [Which standards it follows, and how](docs/standards-profile.md)

Built by [Mukarram Raza](https://razadev.pages.dev/), software engineer. See it with the rest of my [work](https://razadev.pages.dev/work/#p-oauth_2-1).

## License

[MIT](LICENSE)
