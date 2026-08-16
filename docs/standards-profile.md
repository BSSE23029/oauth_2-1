# Standards-Facing Profile

## Supported contracts

The portable layer supplies the security-sensitive mechanics that do not require
an operating system or a particular network stack:

- PKCE S256 and authorization-response state binding;
- exact registered client/redirect matching in the server storage contract;
- case-sensitive, space-delimited bounded scopes;
- consent subset enforcement;
- secure-channel, HTTP method, and form media-type policy;
- bounded `application/x-www-form-urlencoded` value decoding;
- single-use authorization codes and refresh-token rotation; and
- access-token validation and revocation.

These contracts follow [OAuth 2.0](https://www.rfc-editor.org/rfc/rfc6749),
[PKCE](https://www.rfc-editor.org/rfc/rfc7636),
[Token Revocation](https://www.rfc-editor.org/rfc/rfc7009), and the
[OAuth 2.0 Security Best Current Practice](https://www.rfc-editor.org/rfc/rfc9700).
OAuth 2.1 remains a developing specification, so compatibility claims should
name the concrete behavior above rather than imply blanket draft conformance.

## Transport contract

`SecureTransport::channel_security` is an assertion made by the concrete network
adapter for its current session. It may return
`AuthenticatedConfidential` only after encryption and peer authentication have
succeeded. A TCP connection, radio link, UART, or unauthenticated encrypted link
must report `Insecure`.

The core checks that assertion but cannot verify a TLS implementation from a
trait value. Certificate roots, server-name validation, protocol versions,
cipher suites, session resumption, hardware acceleration, and entropy remain the
TLS adapter's audited responsibility.

## Bounded HTTP handoff

The application must bound the complete request before calling the core. A safe
pipeline is:

```text
network/TLS record -> bounded HTTP parser -> endpoint metadata validation
                   -> bounded form lookup -> domain parser -> state machine
```

Reject oversized headers or bodies before buffering them. Reject duplicate
security-sensitive parameters. Do not log authorization codes, verifiers,
access tokens, refresh tokens, raw request bodies, or TLS key material.

## Refresh storage invariant

The provided refresh manager is volatile RAM storage. For reset-safe deployments,
persist this transition atomically:

```text
active(token N) -> used(token N) + active(token N+1)
replay(token N) -> revoked(all records in family)
```

Power loss must never leave both rotations active. Used records remain sensitive
and must be protected at rest until their common family expiry.
