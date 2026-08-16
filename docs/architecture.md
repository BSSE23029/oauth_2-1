# Dual-Role Architecture

## Purpose

The library defines a shared, platform-agnostic core for two OAuth roles:

- `Client` creates PKCE material and persists one active token session.
- `Server` validates registrations, issues single-use authorization codes,
  verifies PKCE, and persists issued token sessions.

Both roles share domain and cryptographic code. They deliberately do not share a
storage abstraction because their persistence and atomicity requirements differ.

## Layer boundaries

```text
Application / endpoint routing / consent UX
                   │
Client or Server state machine             orchestration
                   │
HTTP policy / scopes / refresh rotation    standards profile
                   │
PKCE + bounded domain values               protocol and policy
                   │
Clock / entropy / role storage traits      platform boundary
                   │
PAC, HAL, flash, EEPROM, secure element,
database, embedded-io transport            deployment adapters
```

Transport does not belong in PKCE or domain values. Persistence does not parse
wire requests. Board startup and interrupt ownership remain in a target-specific
binary crate.

## Fixed memory model

The production crate has no `alloc` dependency and uses exact arrays:

| Value | Capacity | Reason |
|---|---:|---|
| Authorization code | 16 bytes | 128 bits of RNG output |
| Authorization state | 16 bytes | response binding and request-forgery defense |
| PKCE verifier | 43 bytes | unpadded base64url of 32 bytes |
| PKCE challenge | 43 bytes | unpadded base64url of SHA-256 |
| Access token | 32 bytes | 256 bits of RNG output |
| Refresh token | 32 bytes | 256 bits of RNG output |
| Refresh family ID | 16 bytes | lineage replay boundary |
| Client ID | 64 bytes maximum | bounded owned grant metadata |
| Scope string | 128 bytes maximum | bounded case-sensitive tokens |

`ClientId` stores a byte array plus occupied length. Construction accepts only a
non-empty UTF-8 string of 64 bytes or fewer, so later reads cannot expose unused
capacity.

These records are not DMA wire structures. A future DMA adapter must define its
own `#[repr(C, align(N))]` buffers and serialize fields explicitly rather than
assuming Rust domain layout is stable.

## Client state

```text
Idle ── start_authorization(TRNG) ──> Verifier + state pending
  ▲                                      │
  └── constant-time state check consumes both ──┘

token + TTL ── checked clock addition ──> ClientStorage::save_session
```

Starting a second authorization clears the previous verifier and state. A
response mismatch consumes and clears both values. Dropping the client clears
still-pending secrets. Hardware RNG health failures return typed errors.

## Server state

Authorization:

1. Require an exact registered client ID and redirect URI pair.
2. Convert the client ID into bounded owned storage.
3. Checked-add the 60-second authorization-code lifetime.
4. Fill a 16-byte code from `CryptoRng` and persist its grant.

Token exchange:

1. Atomically fetch and remove the code through `consume_grant`.
2. Reject the grant when `now >= expires_at`.
3. Require the token-request client ID to match the grant owner.
4. Derive PKCE S256 and compare all challenge bytes in constant time.
5. Checked-add the one-hour token lifetime.
6. Fill a 32-byte token from `CryptoRng` and persist its session.

Consumption occurs before validation. A failed, expired, or mismatched exchange
therefore cannot replay the same code.

## Async wire protocol

Every message uses a four-byte frame header followed by a bounded payload:

```text
+---------+----------+-----------------+-------------------+
| version | kind     | length (u16 BE) | payload           |
| 1 byte  | 1 byte   | 2 bytes         | 0..253 bytes      |
+---------+----------+-----------------+-------------------+
```

The async layer loops across partial reads and writes, detects EOF, rejects
unknown versions/kinds and oversized payloads, and treats oversized input as a
terminal stream error without draining it. Callers must close or reset such a
stream. Frame payload capacity is overwritten when a frame is dropped.

The authorization request carries bounded client/redirect strings, PKCE
challenge, and 128-bit state. A successful authorization response echoes state
beside the code. Token requests carry a bounded client ID and exact code/verifier
arrays. Responses expose only stable status categories; local storage errors never
cross the wire.

Frames provide bounds, not channel security. Production transports must provide
peer authentication, confidentiality, and integrity through `embedded-tls` or an
equivalent hardware-backed secure channel. Bearer tokens and verifiers must never
be sent over unprotected TCP, UART, or radio links.

## Standards-facing HTTP boundary

`validate_http_endpoint` requires a `SecureTransport` adapter to report an
authenticated, confidential channel. Token and revocation endpoints additionally
require POST and `application/x-www-form-urlencoded`. `decode_form_value` scans a
complete bounded body, rejects duplicates, validates percent escapes, and decodes
one selected value into caller-owned storage.

This boundary does not parse request lines, headers, chunked bodies, or TLS
records. A deployment supplies a bounded HTTP parser and audited TLS engine, then
passes validated metadata and a complete form body to the core.

## Scopes, consent, and refresh rotation

`ScopeSet` stores at most 128 ASCII bytes with one space between case-sensitive
tokens. `evaluate_consent` accepts only a subset of the original request, so a UI
or headless policy cannot escalate permissions accidentally.

`FixedRefreshTokens<RECORDS>` binds a family to one client, scope set, and absolute
expiry. Rotation marks the presented token used and creates one successor. Replay
marks every retained family record revoked. Used ancestors cannot be discarded
before family expiry without losing replay detection, so record exhaustion is an
explicit typed outcome rather than an allocation path.

## Adapter invariants

### Entropy

Production `RngCore + CryptoRng` implementations must read a healthy hardware
TRNG or a cryptographically secure generator seeded from one. Deterministic RNGs
are test-only. Adapters must propagate or fail closed on hardware health errors;
they must never substitute timestamps, counters, device IDs, or fixed seeds.

### Clock

`Clock::now_seconds` must use one stable epoch and must not move backward during
an active flow. Checked arithmetic prevents wrapped expiry values. A monotonic
timer is sufficient when sessions do not need to survive reset; persistent
sessions require a trusted epoch or equivalent reboot-safe expiry policy.

### Client storage

`PersistentSessionSlot` provides a 112-byte, two-record adapter over
`embedded_storage::Storage`. It alternates records and writes a commit marker
last, preserving the previous valid session if replacement is interrupted. Its
checksum detects accidental corruption but provides no authenticity or secrecy.
Secrets should be kept in hardware-protected storage where available.

### Server storage

`consume_grant` must fetch and invalidate a code atomically. A critical section
can protect a fixed in-memory table on a single MCU. Multi-core or external
storage implementations require an atomic transaction or compare-and-delete.

`FixedServerStorage<CLIENTS, GRANTS, TOKENS>` provides independent compile-time
budgets for registered client/redirect pairs, pending grants, and active tokens.
It reuses expired grant/token slots, rejects random-value collisions, consumes
codes once, and compares code/token bytes with constant-time primitives. Resource
servers call `Server::validate_token`; a token is expired when
`now >= expires_at`. The backend retains the owning client ID for future scope or
audience policy without placing those policies in storage. `Server::revoke_token`
removes a matching token idempotently through the same constant-time lookup rule.

## Bare-metal composition

A target crate, not this library, must provide:

- `#![no_std]` and `#![no_main]`;
- `#[cortex_m_rt::entry]` or the target-equivalent entry point;
- an explicit panic handler such as `panic-halt` or `panic-rtt-target`;
- PAC/HAL peripheral initialization in the vendor-required order;
- safe interrupt sharing through atomics, `critical-section`, RTIC, or Embassy;
- watchdog refresh points in long operations; and
- an `embedded-io` or `embedded-io-async` transport adapter.

`OAuthApplication` is the shared caller-facing ownership root. Architecture entry
crates construct it after PAC/HAL initialization. No reset entry point is included
in the platform-agnostic library because a library cannot select the application's
MCU, runtime, panic policy, vector table, or peripherals.

## Remaining deployment work

1. Select a board and implement its healthy TRNG, monotonic/trusted clock,
   watchdog, and protected storage adapters.
2. Bind a bounded HTTP parser and TLS engine to `SecureTransport`.
3. Implement consent display/input behavior or an audited headless policy.
4. Use durable transactional server and refresh storage when reset survival or
   multiple writers are required.
